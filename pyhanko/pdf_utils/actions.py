"""
Auditing and sanitisation of PDF action-related entry points.

This module implements the machinery behind
:meth:`.PdfFileReader.audit_actions`: it walks the well-known "entry points"
from which a PDF viewer can be instructed to execute an action or jump to a
destination, classifies each of them as either safe to keep (an internal
page-jump chain) or to be dropped, and provides helpers to remove the
unwanted entries when copying a document into a new writer.

Entry paths are expressed as tuples of dictionary keys (``str``) and
zero-based array indices (``int``), relative to the document catalog.
Crossing an indirect reference does not add a segment to the path.
"""

from typing import Any, Callable, Dict, List, Tuple

from . import generic
from .misc import PdfReadError

__all__ = [
    'KEEP',
    'DROP',
    'audit_actions',
    'strip_dropped_entries',
]

KEEP = 'keep'
DROP = 'drop'

#: PDF object types allowed as numeric coordinate/zoom parameters in a
#: destination array. Booleans are deliberately excluded even though they are
#: technically integers.
_NUMERIC_TYPES = (
    generic.NumberObject,
    generic.FloatObject,
)

PathSegment = Any
EntryPath = Tuple[PathSegment, ...]


def _is_dictionary(obj) -> bool:
    # streams are dictionaries as well, but they are never valid action
    # objects or event dictionaries in this context
    return isinstance(obj, generic.DictionaryObject) and not isinstance(
        obj, generic.StreamObject
    )


def _safe_dereference(obj):
    """
    Dereference an indirect object, converting any read failure into a
    :class:`.PdfReadError`.
    """
    try:
        return obj.get_object()
    except PdfReadError:
        raise
    except Exception as e:  # pragma: nocover
        raise PdfReadError(
            f"Failed to dereference object while auditing actions: {e}"
        ) from e


def _resolve(obj):
    while isinstance(obj, generic.IndirectObject):
        obj = _safe_dereference(obj)
    return obj


def _collect_pages(
    root: generic.DictionaryObject,
) -> Tuple[set, List[Tuple[EntryPath, generic.DictionaryObject]]]:
    """
    Walk the page tree and return

    * a set of :class:`.Reference` objects corresponding to all page objects
      in the tree (used to validate internal destinations), and
    * a list of ``(path_prefix, page_object)`` pairs, where ``path_prefix``
      is the catalog-relative path of the page object (without a trailing
      segment for the indirect reference itself).

    Structural problems in the page tree raise :class:`.PdfReadError`.
    """

    try:
        pages_root_ref = root.raw_get('/Pages')
    except KeyError:
        raise PdfReadError("Document catalog has no /Pages entry")
    if not isinstance(pages_root_ref, generic.IndirectObject):
        raise PdfReadError("Page tree root must be an indirect object")
    pages_root = _safe_dereference(pages_root_ref)
    if not _is_dictionary(pages_root):
        raise PdfReadError("Page tree root is not a dictionary")

    page_refs: set = set()
    pages: List[Tuple[EntryPath, generic.DictionaryObject]] = []
    seen_nodes: set = set()

    def walk(node_ref: generic.IndirectObject, prefix: EntryPath):
        ref = node_ref.reference
        if ref in seen_nodes:
            raise PdfReadError("Circular reference in page tree")
        seen_nodes.add(ref)

        node = _safe_dereference(node_ref)
        if not _is_dictionary(node):
            raise PdfReadError("Page tree node is not a dictionary")
        try:
            node_type = node['/Type']
        except KeyError:
            raise PdfReadError("Page tree node is missing /Type")

        if node_type == '/Page':
            page_refs.add(ref)
            pages.append((prefix, node))
            return
        if node_type != '/Pages':
            raise PdfReadError(
                f"Unexpected /Type {node_type} in page tree node"
            )

        try:
            kids = node['/Kids']
        except KeyError:
            raise PdfReadError("Page tree node is missing /Kids")
        if not isinstance(kids, generic.ArrayObject):
            raise PdfReadError("Page tree /Kids entry is not an array")

        for ix, kid in enumerate(kids):
            raw_kid = kids.raw_get(ix)
            if not isinstance(raw_kid, generic.IndirectObject):
                raise PdfReadError(
                    "Page tree node children must be indirect objects"
                )
            walk(raw_kid, prefix + ('/Kids', ix))

    walk(pages_root_ref, ('/Pages',))

    try:
        declared_count = pages_root['/Count']
    except KeyError:
        raise PdfReadError("Page tree root is missing /Count")
    if not isinstance(declared_count, generic.NumberObject) or isinstance(
        declared_count, bool
    ):
        raise PdfReadError("Page tree /Count must be an integer")
    if int(declared_count) != len(pages):
        raise PdfReadError(
            "Page tree /Count does not match the number of pages"
        )

    return page_refs, pages


def _walk_fields(
    container: generic.DictionaryObject,
    container_key: str,
    prefix: EntryPath,
    visit: Callable[[EntryPath, generic.DictionaryObject], None],
):
    """
    Walk a :class:`.DictionaryObject` containing a ``/Kids`` array of field
    dictionaries (the document catalog's ``/AcroForm`` or a parent field).
    ``visit`` is invoked on every field dictionary together with its
    catalog-relative path prefix.
    """

    try:
        kids = container[container_key]
    except KeyError:
        return
    if not isinstance(kids, generic.ArrayObject):
        raise PdfReadError(f"{container_key} entry is not an array")

    for ix in range(len(kids)):
        raw_kid = kids.raw_get(ix)
        field = _resolve(raw_kid)
        if not _is_dictionary(field):
            raise PdfReadError("Field tree node is not a dictionary")
        field_prefix = prefix + (container_key, ix)
        visit(field_prefix, field)
        _walk_fields(field, '/Kids', field_prefix, visit)


class _ActionChecker:
    """
    Classifies action graphs reachable from a single entry point.

    The verdict for any given action object is memoised across entry points,
    so two entries sharing a common successor are evaluated independently of
    each other: a bad entry never taints a shared successor used by another,
    valid entry.
    """

    def __init__(self, page_refs: set):
        self.page_refs = page_refs
        self._memo: Dict[Any, bool] = {}
        self._active: set = set()

    @staticmethod
    def _key(obj):
        if isinstance(obj, generic.IndirectObject):
            return ('ref', obj.reference)
        return ('inline', id(obj))

    def _valid_destination(self, dest) -> bool:
        dest = _resolve(dest)
        if not isinstance(dest, generic.ArrayObject) or len(dest) < 2:
            return False
        first = dest.raw_get(0)
        if not isinstance(first, generic.IndirectObject):
            return False
        if first.reference not in self.page_refs:
            return False
        second = dest.raw_get(1)
        if not isinstance(second, generic.NameObject):
            return False
        for ix in range(2, len(dest)):
            item = dest.raw_get(ix)
            if isinstance(item, generic.NullObject):
                continue
            if isinstance(item, bool) or not isinstance(
                item, _NUMERIC_TYPES
            ):
                return False
        return True

    def _next_actions(self, action_dict):
        try:
            nxt = action_dict.raw_get('/Next')
        except KeyError:
            return []
        nxt = _resolve(nxt)
        if isinstance(nxt, generic.ArrayObject):
            return [nxt.raw_get(ix) for ix in range(len(nxt))]
        return [nxt]

    def is_legal_action(self, raw_obj) -> bool:
        """
        Return ``True`` iff ``raw_obj`` is (or references) a legal internal
        ``/GoTo`` action whose entire ``/Next`` graph is legal and acyclic.

        Any failure to read the action or one of its successors is treated
        as a negative verdict (``False``), never as a structural error:
        an unreadable action causes its entry point to be classified as
        ``"drop"``.
        """

        try:
            obj = _resolve(raw_obj)
            if not _is_dictionary(obj):
                return False

            key = self._key(obj)
            cached = self._memo.get(key)
            if cached is not None:
                return cached
            if key in self._active:
                # cycle: this chain cannot terminate in a legal action
                return False
            self._active.add(key)
            try:
                result = self._check_resolved(obj)
            finally:
                self._active.discard(key)
            self._memo[key] = result
            return result
        except PdfReadError:
            return False

    def _check_resolved(self, action_dict) -> bool:
        try:
            subtype = action_dict.raw_get('/S')
        except KeyError:
            return False
        if subtype != '/GoTo':
            return False
        try:
            dest = action_dict.raw_get('/D')
        except KeyError:
            return False
        if not self._valid_destination(dest):
            return False

        for nxt in self._next_actions(action_dict):
            if not self.is_legal_action(nxt):
                return False
        return True


def _is_legal_open_action(raw_obj, checker: _ActionChecker) -> bool:
    """
    An ``/OpenAction`` entry is either a destination array or an action
    dictionary. Unreadable entries are reported as illegal (``False``).
    """
    try:
        resolved = _resolve(raw_obj)
        if isinstance(resolved, generic.ArrayObject):
            return checker._valid_destination(resolved)
        return checker.is_legal_action(raw_obj)
    except PdfReadError:
        return False


def audit_actions(handler) -> Dict[EntryPath, str]:
    """
    Audit the action-related entry points in a PDF document.

    The following entry points are inspected:

    * the catalog's ``/OpenAction``;
    * each page's ``/AA`` (one entry per event) and its annotations'
      ``/A`` and ``/AA`` entries;
    * the ``/AA`` entries of all fields and subfields of the catalog's
      ``/AcroForm``;
    * ``/Names`` → ``/JavaScript``, which is always classified as
      ``"drop"`` when present.

    :param handler:
        A :class:`.PdfHandler` (typically a :class:`.PdfFileReader`).
    :return:
        A dictionary mapping catalog-relative entry paths (tuples of names
        and zero-based array indices) to either :data:`KEEP` or
        :data:`DROP`.
    :raises PdfReadError:
        Raised when the page tree or field tree is malformed, an event
        dictionary cannot be read, or the input is encrypted.
    """

    if getattr(handler, 'encrypted', False):
        raise PdfReadError(
            "Cannot audit action entry points on an encrypted input handler"
        )

    root = handler.root
    page_refs, pages = _collect_pages(root)
    checker = _ActionChecker(page_refs)
    result: Dict[EntryPath, str] = {}

    # 1. Catalog /OpenAction
    try:
        open_action = root.raw_get('/OpenAction')
    except KeyError:
        pass
    else:
        result[('/OpenAction',)] = (
            KEEP if _is_legal_open_action(open_action, checker) else DROP
        )

    # 2. Page-level entries: page /AA and annotation /A + /AA
    for page_prefix, page in pages:
        try:
            aa_raw = page.raw_get('/AA')
        except KeyError:
            aa_raw = None
        if aa_raw is not None:
            aa = _resolve(aa_raw)
            if not _is_dictionary(aa):
                raise PdfReadError(
                    "Page /AA entry is not an event dictionary"
                )
            for event in aa.keys():
                event_path = page_prefix + ('/AA', event)
                result[event_path] = (
                    KEEP
                    if checker.is_legal_action(aa.raw_get(event))
                    else DROP
                )

        try:
            annots = page['/Annots']
        except KeyError:
            annots = None
        if annots is not None:
            if not isinstance(annots, generic.ArrayObject):
                raise PdfReadError("Page /Annots entry is not an array")
            for annot_ix in range(len(annots)):
                annot = _resolve(annots.raw_get(annot_ix))
                if not _is_dictionary(annot):
                    raise PdfReadError(
                        "Annotation in page /Annots is not a dictionary"
                    )
                annot_prefix = page_prefix + ('/Annots', annot_ix)
                try:
                    a_raw = annot.raw_get('/A')
                except KeyError:
                    a_raw = None
                if a_raw is not None:
                    result[annot_prefix + ('/A',)] = (
                        KEEP
                        if checker.is_legal_action(a_raw)
                        else DROP
                    )
                try:
                    annot_aa_raw = annot.raw_get('/AA')
                except KeyError:
                    annot_aa_raw = None
                if annot_aa_raw is not None:
                    annot_aa = _resolve(annot_aa_raw)
                    if not _is_dictionary(annot_aa):
                        raise PdfReadError(
                            "Annotation /AA entry is not an event dictionary"
                        )
                    for event in annot_aa.keys():
                        result[annot_prefix + ('/AA', event)] = (
                            KEEP
                            if checker.is_legal_action(
                                annot_aa.raw_get(event)
                            )
                            else DROP
                        )

    # 3. AcroForm field /AA entries (including subfields)
    try:
        acroform = root['/AcroForm']
    except KeyError:
        acroform = None
    if acroform is not None:
        if not _is_dictionary(acroform):
            raise PdfReadError("Catalog /AcroForm entry is not a dictionary")

        def visit_field(prefix: EntryPath, field: generic.DictionaryObject):
            try:
                field_aa_raw = field.raw_get('/AA')
            except KeyError:
                return
            field_aa = _resolve(field_aa_raw)
            if not _is_dictionary(field_aa):
                raise PdfReadError(
                    "Field /AA entry is not an event dictionary"
                )
            for event in field_aa.keys():
                result[prefix + ('/AA', event)] = (
                    KEEP
                    if checker.is_legal_action(field_aa.raw_get(event))
                    else DROP
                )

        _walk_fields(acroform, '/Fields', ('/AcroForm',), visit_field)

    # 4. /Names -> /JavaScript: always drop
    try:
        names = root['/Names']
    except KeyError:
        names = None
    if names is not None:
        if not _is_dictionary(names):
            raise PdfReadError("Catalog /Names entry is not a dictionary")
        if '/JavaScript' in names:
            result[('/Names', '/JavaScript')] = DROP

    return result


def strip_dropped_entries(root: generic.DictionaryObject, audit: Dict[EntryPath, str]):
    """
    Remove the entry points classified as :data:`DROP` from a copied object
    graph.

    Only dictionary keys are deleted; array elements are never removed, so
    the zero-based array indices in the remaining entry paths stay stable.
    The object graph is modified in place.

    :param root:
        The document catalog dictionary of the output writer.
    :param audit:
        The result of an :func:`audit_actions` run on the corresponding input.
    """

    for path, verdict in audit.items():
        if verdict != DROP:
            continue
        current = root
        # walk up to (but not including) the final dictionary key
        for segment in path[:-1]:
            current = _resolve(current)
            if isinstance(segment, str):
                current = current.raw_get(segment)
            else:
                arr = _resolve(current)
                current = arr.raw_get(segment)
        parent = _resolve(current)
        if not isinstance(parent, generic.DictionaryObject):
            raise PdfReadError(
                f"Cannot drop entry at {path}: parent is not a dictionary"
            )
        del parent[path[-1]]

"""
Utilities to support explicit form field approval statements attached to
PDF approval signatures.

The signer can declare that a number of text fields are approved by recording
their fully qualified names in an entry of the (signed) signature dictionary.
The validator can then check that the declared fields are still present,
uniquely named and carry the same value as in the revision that was signed.

.. versionadded:: 0.27.0
"""

import codecs
import logging
from typing import Dict, List, Optional, Tuple

from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.reader import HistoricalResolver, PdfFileReader
from pyhanko.pdf_utils.rw_common import PdfHandler
from pyhanko.sign.fields import enumerate_form_fields, find_text_fields
from pyhanko.sign.general import extract_pdf_signature_contents

__all__ = [
    'APPROVAL_FIELDS_KEY',
    'APPROVAL_STATUS_APPROVED',
    'APPROVAL_STATUS_CHANGED',
    'APPROVAL_STATUS_UNAPPROVED',
    'APPROVAL_STATUS_UNVERIFIED',
    'approval_statement_as_pdf_object',
    'read_approval_statement',
    'validate_approval_fields',
]

logger = logging.getLogger(__name__)

#: Name of the custom signature dictionary entry holding the approval
#: statement, i.e. an array of fully qualified text field names.
APPROVAL_FIELDS_KEY = pdf_name('/PyHanko_ApprovedFields')

#: Status string: the field was covered by a valid approval statement and its
#: identity and value are unchanged in every revision up to the current one.
APPROVAL_STATUS_APPROVED = 'approved'

#: Status string: the field was covered by a valid approval statement, but its
#: identity and/or value changed in at least one later revision.
APPROVAL_STATUS_CHANGED = 'changed'

#: Status string: the field is not covered by the signature's approval
#: statement, even though the statement itself could be read.
APPROVAL_STATUS_UNAPPROVED = 'unapproved'

#: Status string: the approval statement could not be relied upon (e.g.
#: because the signature failed validation, or its signed content no longer
#: matches the revision it purports to cover).
APPROVAL_STATUS_UNVERIFIED = 'unverified'


def approval_statement_as_pdf_object(
    field_names: List[str],
) -> generic.ArrayObject:
    """
    Render an approval statement as a PDF array of text strings.
    """

    return generic.ArrayObject(
        generic.TextStringObject(name) for name in field_names
    )


def read_approval_statement(
    sig_object: generic.DictionaryObject,
) -> Optional[List[str]]:
    """
    Read the approval statement from a signature dictionary.

    :param sig_object:
        The signature dictionary (as it appears in the signed revision).
    :return:
        A list of fully qualified field names, or ``None`` if the signature
        dictionary does not carry a well-formed approval statement.
    """

    try:
        raw = sig_object.raw_get(APPROVAL_FIELDS_KEY)
    except KeyError:
        return None
    if not isinstance(raw, generic.ArrayObject):
        logger.warning(
            "Signature dictionary entry %s is not an array; ignoring "
            "approval statement.",
            APPROVAL_FIELDS_KEY,
        )
        return None

    names: List[str] = []
    for entry in raw:
        if isinstance(entry, generic.TextStringObject):
            names.append(str(entry))
        elif isinstance(entry, generic.ByteStringObject):
            raw_bytes = bytes(entry)
            try:
                if raw_bytes.startswith(codecs.BOM_UTF16_BE):
                    # the 'utf-16' codec takes care of the byte order mark
                    names.append(raw_bytes.decode('utf-16'))
                else:
                    names.append(
                        generic.decode_pdfdocencoding(raw_bytes)
                    )
            except (UnicodeDecodeError, LookupError):
                logger.warning(
                    "Could not decode an entry of the approval statement; "
                    "ignoring the entire statement."
                )
                return None
        else:
            logger.warning(
                "Approval statement contains a non-string entry; ignoring "
                "the entire statement."
            )
            return None
    return names


def _normalise_pdf_value(value):
    """
    Normalise a PDF object into a plain Python value suitable for equality
    comparison.
    """
    if isinstance(value, generic.TextStringObject):
        return ('text', str(value))
    if isinstance(value, generic.ByteStringObject):
        return ('bytes', bytes(value))
    if isinstance(value, generic.ArrayObject):
        return ('array', tuple(_normalise_pdf_value(v) for v in value))
    if isinstance(value, generic.DictionaryObject):
        # form field /V values of dictionary type are rare, but compare
        # them key-by-key to be safe
        return (
            'dict',
            tuple(
                (str(k), _normalise_pdf_value(v))
                for k, v in sorted(
                    ((k, value[k]) for k in value.keys()),
                    key=lambda kv: str(kv[0]),
                )
            ),
        )
    if isinstance(value, generic.NameObject):
        return ('name', str(value))
    return ('raw', value)


def _text_field_value(field: generic.DictionaryObject):
    # A missing or null /V entry means the field is unfilled, whereas the
    # empty string is a perfectly valid field value. We still keep the
    # missing/null distinction internally, so that turning a missing entry
    # into a null one (or vice versa) is detected as a change.
    try:
        value = field.raw_get('/V')
    except KeyError:
        return ('missing', None)
    if isinstance(value, generic.NullObject):
        return ('null', None)
    if isinstance(value, generic.IndirectObject):
        value = value.get_object()
    return ('value', _normalise_pdf_value(value))


def _field_matches(
    field: generic.DictionaryObject,
    field_ref: generic.IndirectObject,
    expected_ref: generic.Reference,
    expected_value,
) -> bool:
    if (
        field_ref.reference.idnum != expected_ref.idnum
        or field_ref.reference.generation != expected_ref.generation
    ):
        return False
    return _text_field_value(field) == expected_value


def _find_sig_field_fq_names(
    handler: PdfHandler, target_ref: generic.Reference
) -> List[str]:
    matches = []
    for fq_name, field, field_ref in enumerate_form_fields(handler):
        if field.get('/FT') == '/Sig' and (
            field_ref.reference.idnum == target_ref.idnum
            and field_ref.reference.generation == target_ref.generation
        ):
            matches.append(fq_name)
    return matches


def _check_signed_field_identity(
    historical_handler: HistoricalResolver,
    current_sig_field_ref: generic.Reference,
    current_sig_object_ref: generic.Reference,
    current_fq_name: str,
    current_contents: bytes,
) -> bool:
    # the full name of the current signature field must already have been
    # attached to the very same field object in the signed revision
    historical_names = _find_sig_field_fq_names(
        historical_handler, current_sig_field_ref
    )
    if current_fq_name not in historical_names:
        return False

    try:
        historical_field = historical_handler.get_object(
            current_sig_field_ref
        )
    except Exception:
        logger.warning(
            "Could not locate the current signature field in the signed "
            "revision.",
            exc_info=True,
        )
        return False
    if not isinstance(historical_field, generic.DictionaryObject):
        return False
    try:
        historical_sig_ref = historical_field.raw_get('/V')
        historical_sig_obj = historical_sig_ref.get_object()
    except (KeyError, generic.PdfError, AttributeError):
        return False
    if not isinstance(historical_sig_obj, generic.DictionaryObject):
        return False

    # the signature dictionary must be the same object
    historical_sig_ref_obj = (
        historical_sig_ref.reference
        if isinstance(historical_sig_ref, generic.IndirectObject)
        else historical_sig_ref
    )
    if (
        historical_sig_ref_obj.idnum != current_sig_object_ref.idnum
        or historical_sig_ref_obj.generation
        != current_sig_object_ref.generation
    ):
        return False

    try:
        historical_contents = extract_pdf_signature_contents(
            historical_sig_obj
        )
    except Exception:
        logger.warning(
            "Could not read the signature contents in the signed revision.",
            exc_info=True,
        )
        return False
    return historical_contents == current_contents


def validate_approval_fields(
    reader: PdfFileReader,
    signed_revision: int,
    current_sig_field_ref: generic.Reference,
    current_sig_fq_name: str,
    current_sig_object_ref: generic.Reference,
    current_sig_object: generic.DictionaryObject,
    required_approvals: List[str],
    statement_trusted: bool,
) -> Dict[str, str]:
    """
    Check the form field approval statement of an embedded signature against
    the current state of the document.

    :param reader:
        Reader for the full document.
    :param signed_revision:
        Revision in which the signature was applied.
    :param current_sig_field_ref:
        Reference to the signature field in the *current* revision.
    :param current_sig_fq_name:
        Full name of the signature field in the current revision.
    :param current_sig_object_ref:
        Reference to the signature dictionary in the *current* revision.
    :param current_sig_object:
        The signature dictionary as read from the current revision.
    :param required_approvals:
        The nonempty list of field names the caller requires to be approved.
    :param statement_trusted:
        Flag indicating whether the signature's digest, CMS validation and
        trust chain checks all succeeded and the signature covers the entire
        signed revision.
    :return:
        A dictionary mapping each requested field name to one of the
        ``APPROVAL_STATUS_*`` status strings.
    """

    # If the signed content itself cannot be trusted, neither can the
    # approval statement it carries.
    if not statement_trusted:
        return {
            name: APPROVAL_STATUS_UNVERIFIED for name in required_approvals
        }

    historical_handler = reader.get_historical_resolver(signed_revision)

    # The full name, object number and generation of the signature field,
    # together with the signature object's object number/generation and
    # signature contents, must match the signed revision.
    sig_field_ok = _check_signed_field_identity(
        historical_handler=historical_handler,
        current_sig_field_ref=current_sig_field_ref,
        current_sig_object_ref=current_sig_object_ref,
        current_fq_name=current_sig_fq_name,
        current_contents=extract_pdf_signature_contents(current_sig_object),
    )
    if not sig_field_ok:
        return {
            name: APPROVAL_STATUS_UNVERIFIED for name in required_approvals
        }

    historical_sig_object = historical_handler.get_object(
        current_sig_object_ref
    )
    approved_names = read_approval_statement(historical_sig_object)

    # Snapshot the requested fields in the signed revision: each one must be
    # a uniquely named text field there, and we record its object id,
    # generation and resolved /V value for later comparison.
    snapshots: Dict[str, Optional[Tuple[generic.Reference, object]]] = {}
    for name in required_approvals:
        candidates = find_text_fields(historical_handler, name)
        if len(candidates) != 1:
            # missing or ambiguous in the signed revision
            snapshots[name] = None
            continue
        field, field_ref = candidates[0]
        snapshots[name] = (
            generic.Reference(
                idnum=field_ref.reference.idnum,
                generation=field_ref.reference.generation,
            ),
            _text_field_value(field),
        )

    if approved_names is None:
        # no readable approval statement on an otherwise valid signature
        return {
            name: APPROVAL_STATUS_UNAPPROVED for name in required_approvals
        }

    approved_set = set(approved_names)
    total_revisions = reader.total_revisions
    result: Dict[str, str] = {}
    for name in required_approvals:
        snapshot = snapshots[name]
        if snapshot is None or name not in approved_set:
            result[name] = APPROVAL_STATUS_UNAPPROVED
            continue

        expected_ref, expected_value = snapshot
        status = APPROVAL_STATUS_APPROVED
        # compare against every revision from the signed one up to and
        # including the latest. A change in any revision counts, even if it
        # was later reverted.
        for revision in range(signed_revision, total_revisions):
            if revision == signed_revision:
                handler = historical_handler
            else:
                handler = reader.get_historical_resolver(revision)
            candidates = find_text_fields(handler, name)
            if len(candidates) != 1:
                status = APPROVAL_STATUS_CHANGED
                break
            field, field_ref = candidates[0]
            if not _field_matches(
                field, field_ref, expected_ref, expected_value
            ):
                status = APPROVAL_STATUS_CHANGED
                break
        result[name] = status
    return result

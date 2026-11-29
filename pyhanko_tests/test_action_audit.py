"""
Tests for action entry-point auditing
(:meth:`.PdfFileReader.audit_actions`) and the ``local_actions_only``
switch on :func:`.copy_into_new_writer`.

These tests construct their input documents from scratch, so they do not
depend on any of the (generated) cryptographic test fixtures.
"""

from io import BytesIO

import pytest

from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.actions import DROP, KEEP
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.misc import PdfReadError
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.writer import (
    PageObject,
    PdfFileWriter,
    copy_into_new_writer,
)


def _name(x):
    return pdf_name(x)


def _make_page(w, text):
    page = PageObject(
        contents=w.add_object(
            generic.StreamObject(stream_data=text.encode('ascii'))
        ),
        media_box=(0, 0, 300, 144),
        resources=generic.DictionaryObject(),
    )
    return w.insert_page(page)


def _goto(w, page_ref, fit='/Fit', extra=()):
    return w.add_object(
        generic.DictionaryObject(
            {
                _name('/S'): _name('/GoTo'),
                _name('/D'): generic.ArrayObject(
                    [page_ref, _name(fit), *extra]
                ),
            }
        )
    )


def _serialise(w):
    out = BytesIO()
    w.write(out)
    return out.getvalue()


def _build_doc():
    w = PdfFileWriter()
    p1 = _make_page(w, 'BT (page1) Tj ET')
    p2 = _make_page(w, 'BT (page2) Tj ET')
    root = w.root

    # shared legal successor reused by two distinct entry points
    shared = _goto(w, p2, '/Fit', [generic.NullObject()])

    # /OpenAction: legal GoTo with /XYZ + number/float/null parameters
    root[_name('/OpenAction')] = _goto(
        w,
        p1,
        '/XYZ',
        [
            generic.NullObject(),
            generic.NumberObject(10),
            generic.FloatObject('2.5'),
        ],
    )

    uri = w.add_object(
        generic.DictionaryObject(
            {
                _name('/S'): _name('/URI'),
                _name('/URI'): generic.TextStringObject(
                    'https://evil.example'
                ),
            }
        )
    )
    page_open = w.add_object(
        generic.DictionaryObject(
            {
                _name('/S'): _name('/GoTo'),
                _name('/D'): generic.ArrayObject([p1, _name('/Fit')]),
                _name('/Next'): shared,
            }
        )
    )
    page1 = p1.get_object()
    page1[_name('/AA')] = generic.DictionaryObject(
        {_name('/O'): page_open, _name('/C'): uri}
    )

    js = w.add_object(
        generic.DictionaryObject(
            {
                _name('/S'): _name('/JavaScript'),
                _name('/JS'): generic.TextStringObject('app.alert(1)'),
            }
        )
    )
    annot = w.add_object(
        generic.DictionaryObject(
            {
                _name('/Type'): _name('/Annot'),
                _name('/Subtype'): _name('/Link'),
                _name('/Rect'): generic.ArrayObject(
                    map(generic.NumberObject, (0, 0, 10, 10))
                ),
                _name('/A'): _goto(
                    w, p2, '/FitH', [generic.NumberObject(0)]
                ),
                _name('/AA'): generic.DictionaryObject(
                    {_name('/E'): js, _name('/FO'): shared}
                ),
            }
        )
    )
    page1[_name('/Annots')] = generic.ArrayObject([annot])

    subfield = w.add_object(
        generic.DictionaryObject(
            {
                _name('/T'): generic.TextStringObject('child'),
                _name('/FT'): _name('/Tx'),
                _name('/V'): generic.TextStringObject('field value stays'),
                _name('/AA'): generic.DictionaryObject(
                    {_name('/K'): _goto(w, p2)}
                ),
            }
        )
    )
    parent = w.add_object(
        generic.DictionaryObject(
            {
                _name('/T'): generic.TextStringObject('parent'),
                _name('/Kids'): generic.ArrayObject([subfield]),
                _name('/AA'): generic.DictionaryObject({_name('/F'): js}),
            }
        )
    )
    root[_name('/AcroForm')] = generic.DictionaryObject(
        {_name('/Fields'): generic.ArrayObject([parent])}
    )

    root[_name('/Names')] = generic.DictionaryObject(
        {
            _name('/JavaScript'): w.add_object(
                generic.DictionaryObject(
                    {
                        _name('/Names'): generic.ArrayObject(
                            [generic.TextStringObject('x'), js]
                        )
                    }
                )
            )
        }
    )
    return w, p1, p2, shared


EXPECTED = {
    ('/OpenAction',): KEEP,
    ('/Pages', '/Kids', 0, '/AA', '/O'): KEEP,
    ('/Pages', '/Kids', 0, '/AA', '/C'): DROP,
    ('/Pages', '/Kids', 0, '/Annots', 0, '/A'): KEEP,
    ('/Pages', '/Kids', 0, '/Annots', 0, '/AA', '/E'): DROP,
    ('/Pages', '/Kids', 0, '/Annots', 0, '/AA', '/FO'): KEEP,
    ('/AcroForm', '/Fields', 0, '/AA', '/F'): DROP,
    ('/AcroForm', '/Fields', 0, '/Kids', 0, '/AA', '/K'): KEEP,
    ('/Names', '/JavaScript'): DROP,
}


def test_audit_classifies_all_entry_points():
    r = PdfFileReader(BytesIO(_serialise(_build_doc()[0])))
    assert r.audit_actions() == EXPECTED


def test_audit_is_repeatable_and_read_only():
    data = _serialise(_build_doc()[0])
    src = BytesIO(data)
    r = PdfFileReader(src)
    assert r.audit_actions() == EXPECTED
    assert r.audit_actions() == EXPECTED
    # bytes untouched
    assert src.getvalue() == data
    # source objects untouched: a dropped entry is still physically present
    page1 = r.root['/Pages']['/Kids'][0]
    assert '/C' in page1['/AA']
    assert '/JavaScript' in r.root['/Names']


def test_sanitised_copy_keeps_only_keep_entries():
    data = _serialise(_build_doc()[0])
    r = PdfFileReader(BytesIO(data))
    w = copy_into_new_writer(r, local_actions_only=True)
    r2 = PdfFileReader(BytesIO(_serialise(w)))

    kept = {path: verdict for path, verdict in EXPECTED.items()
            if verdict == KEEP}
    assert r2.audit_actions() == kept
    assert all(v == KEEP for v in r2.audit_actions().values())


def test_sanitised_copy_preserves_pages_fields_and_sharing():
    w, p1, p2, shared = _build_doc()
    r = PdfFileReader(BytesIO(_serialise(w)))
    out = copy_into_new_writer(r, local_actions_only=True)
    r2 = PdfFileReader(BytesIO(_serialise(out)))

    kids = r2.root['/Pages']['/Kids']
    assert r2.root['/Pages']['/Count'] == 2
    assert b'page1' in kids[0].get_object()['/Contents'].data
    assert b'page2' in kids[1].get_object()['/Contents'].data

    # form field value preserved
    field = r2.root['/AcroForm']['/Fields'][0]['/Kids'][0]
    assert field['/V'] == 'field value stays'

    # retained destination points at a page in the copy's own page tree
    dest0 = r2.root['/OpenAction']['/D'].raw_get(0)
    assert isinstance(dest0, generic.IndirectObject)
    assert dest0.idnum == kids.raw_get(0).idnum

    page1 = kids[0].get_object()
    o_action = page1['/AA']['/O']
    annot = page1['/Annots'][0]
    # chain ordering preserved: /O still has a /Next
    assert o_action['/S'] == '/GoTo'
    # sharing preserved: /O's /Next and the annotation's /FO event point
    # at one and the same successor object
    next_ref = o_action.raw_get('/Next')
    fo_ref = annot['/AA'].raw_get('/FO')
    assert isinstance(next_ref, generic.IndirectObject)
    assert next_ref.reference == fo_ref.reference
    # and that shared successor still targets the second page of the copy
    assert next_ref.get_object()['/D'].raw_get(0).idnum == (
        kids.raw_get(1).idnum
    )

    # dropped entries removed, but array indices stay stable
    assert '/C' not in page1['/AA']
    assert '/E' not in annot['/AA']
    assert '/A' in annot
    assert len(page1['/Annots']) == 1
    assert '/JavaScript' not in r2.root['/Names']


def test_default_switch_copies_everything():
    data = _serialise(_build_doc()[0])
    w = copy_into_new_writer(PdfFileReader(BytesIO(data)))
    r = PdfFileReader(BytesIO(_serialise(w)))
    assert r.audit_actions() == EXPECTED


def test_cycle_drops_entry_but_not_shared_successor():
    w, p1, p2, shared = _build_doc()
    cyc = _goto(w, p1)
    cyc.get_object()[_name('/Next')] = cyc
    w.root[_name('/OpenAction')] = cyc

    audit = PdfFileReader(BytesIO(_serialise(w))).audit_actions()
    assert audit[('/OpenAction',)] == DROP
    # the shared successor is still reachable through a healthy entry
    assert audit[
        ('/Pages', '/Kids', 0, '/Annots', 0, '/AA', '/FO')
    ] == KEEP
    assert audit[('/Pages', '/Kids', 0, '/AA', '/O')] == KEEP


def test_one_bad_branch_drops_whole_entry():
    w, p1, p2, shared = _build_doc()
    bad = generic.DictionaryObject(
        {
            _name('/S'): _name('/GoTo'),
            _name('/D'): generic.ArrayObject(
                [generic.TextStringObject('not-a-page'), _name('/Fit')]
            ),
        }
    )
    good = _goto(w, p2)
    entry = w.add_object(
        generic.DictionaryObject(
            {
                _name('/S'): _name('/GoTo'),
                _name('/D'): generic.ArrayObject([p1, _name('/Fit')]),
                _name('/Next'): generic.ArrayObject([good, bad]),
            }
        )
    )
    w.root[_name('/OpenAction')] = entry
    audit = PdfFileReader(BytesIO(_serialise(w))).audit_actions()
    assert audit[('/OpenAction',)] == DROP
    # unrelated legal entry sharing the successor elsewhere stays keep
    assert audit[
        ('/Pages', '/Kids', 0, '/Annots', 0, '/AA', '/FO')
    ] == KEEP


def test_open_action_as_bare_destination_array():
    w = PdfFileWriter()
    p1 = _make_page(w, 'BT (p) Tj ET')
    w.root[_name('/OpenAction')] = generic.ArrayObject(
        [p1, _name('/XYZ'), generic.NullObject(), generic.NullObject(),
         generic.NullObject()]
    )
    r = PdfFileReader(BytesIO(_serialise(w)))
    assert r.audit_actions() == {('/OpenAction',): KEEP}


@pytest.mark.parametrize(
    'bad_dest',
    [
        # boolean where a number/null is expected
        lambda p: [p, _name('/XYZ'), generic.BooleanObject(True)],
        # destination target is not an indirect page reference
        lambda p: [generic.TextStringObject('x'), _name('/Fit')],
        # missing the fit name
        lambda p: [p],
    ],
)
def test_bad_destinations_are_dropped(bad_dest):
    w = PdfFileWriter()
    p1 = _make_page(w, 'BT (p) Tj ET')
    w.root[_name('/OpenAction')] = generic.ArrayObject(bad_dest(p1))
    r = PdfFileReader(BytesIO(_serialise(w)))
    assert r.audit_actions() == {('/OpenAction',): DROP}


def test_destination_outside_page_tree_is_dropped():
    w = PdfFileWriter()
    _make_page(w, 'BT (p) Tj ET')
    foreign = w.add_object(
        generic.DictionaryObject({_name('/Type'): _name('/XObject')})
    )
    w.root[_name('/OpenAction')] = generic.ArrayObject(
        [foreign, _name('/Fit')]
    )
    r = PdfFileReader(BytesIO(_serialise(w)))
    assert r.audit_actions() == {('/OpenAction',): DROP}


def test_encrypted_input_raises():
    w = _build_doc()[0]
    w.encrypt('owner', 'user')
    r = PdfFileReader(BytesIO(_serialise(w)))
    assert r.encrypted
    with pytest.raises(PdfReadError):
        r.audit_actions()
    with pytest.raises(PdfReadError):
        copy_into_new_writer(r, local_actions_only=True)


def test_bad_page_tree_raises():
    w = PdfFileWriter()
    bad_page = w.add_object(
        generic.DictionaryObject(
            {
                _name('/Type'): _name('/Page'),
                _name('/MediaBox'): generic.ArrayObject(
                    map(generic.NumberObject, (0, 0, 1, 1))
                ),
            }
        )
    )
    pages = w.root['/Pages']
    pages[_name('/Kids')] = generic.ArrayObject([bad_page])
    pages[_name('/Count')] = generic.NumberObject(5)
    r = PdfFileReader(BytesIO(_serialise(w)))
    with pytest.raises(PdfReadError):
        r.audit_actions()


def test_unreadable_event_dictionary_raises():
    w, p1, p2, shared = _build_doc()
    p1.get_object()[_name('/AA')] = generic.ArrayObject([_name('/nope')])
    r = PdfFileReader(BytesIO(_serialise(w)))
    with pytest.raises(PdfReadError):
        r.audit_actions()


def test_bad_field_tree_raises():
    w = _build_doc()[0]
    w.root['/AcroForm'][_name('/Fields')] = generic.ArrayObject(
        [generic.NumberObject(7)]
    )
    r = PdfFileReader(BytesIO(_serialise(w)))
    with pytest.raises(PdfReadError):
        r.audit_actions()


def test_unreadable_action_is_dropped_not_raised():
    w = PdfFileWriter()
    p1 = _make_page(w, 'BT (p) Tj ET')
    # action without /S
    w.root[_name('/OpenAction')] = w.add_object(
        generic.DictionaryObject(
            {_name('/D'): generic.ArrayObject([p1, _name('/Fit')])}
        )
    )
    r = PdfFileReader(BytesIO(_serialise(w)))
    assert r.audit_actions() == {('/OpenAction',): DROP}

    # malformed /Next (neither an action dict nor an array)
    w2 = PdfFileWriter()
    q1 = _make_page(w2, 'BT (p) Tj ET')
    action = _goto(w2, q1)
    action.get_object()[_name('/Next')] = generic.NumberObject(3)
    w2.root[_name('/OpenAction')] = action
    r2 = PdfFileReader(BytesIO(_serialise(w2)))
    assert r2.audit_actions() == {('/OpenAction',): DROP}


def test_clean_document_has_no_entries():
    w = PdfFileWriter()
    _make_page(w, 'BT (p) Tj ET')
    r = PdfFileReader(BytesIO(_serialise(w)))
    assert r.audit_actions() == {}

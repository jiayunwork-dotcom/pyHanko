import asyncio
import codecs
from io import BytesIO

import pytest
from freezegun import freeze_time

from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import fields as sig_fields
from pyhanko.sign import signers
from pyhanko.sign.general import SigningError
from pyhanko.sign.validation import (
    async_validate_pdf_signature,
    validate_pdf_signature,
)
from pyhanko.sign.validation.approvals import (
    APPROVAL_FIELDS_KEY,
    APPROVAL_STATUS_APPROVED,
    APPROVAL_STATUS_CHANGED,
    APPROVAL_STATUS_UNAPPROVED,
    APPROVAL_STATUS_UNVERIFIED,
    read_approval_statement,
)
from pyhanko_tests.samples import MINIMAL, SIMPLE_FORM
from pyhanko_tests.signing_commons import (
    FROM_CA,
    NOTRUST_V_CONTEXT,
    SIMPLE_V_CONTEXT,
)


@pytest.fixture(autouse=True)
def _frozen_time():
    with freeze_time('2020-11-01'):
        yield


def _sign(approval_fields, *, data=SIMPLE_FORM, field_name='Sig1'):
    w = IncrementalPdfFileWriter(BytesIO(data))
    meta = signers.PdfSignatureMetadata(
        field_name=field_name, approval_fields=approval_fields
    )
    return signers.sign_pdf(w, meta, signer=FROM_CA)


def _latest_signature(buf):
    r = PdfFileReader(buf)
    return r, r.embedded_signatures[0]


async def _validate(
    buf, required_approvals, *, trust=True, skip_diff=True, tampered=False
):
    r = PdfFileReader(buf)
    emb = r.embedded_signatures[0]
    vc = SIMPLE_V_CONTEXT() if trust else NOTRUST_V_CONTEXT()
    status = await async_validate_pdf_signature(
        emb,
        signer_validation_context=vc,
        required_approvals=required_approvals,
        skip_diff=skip_diff,
    )
    return r, emb, status


def _set_text_field(out, value=None, *, null=False, delete=False):
    w = IncrementalPdfFileWriter(out)
    tf = w.root['/AcroForm']['/Fields'][1].get_object()
    if delete:
        tf.pop('/V', None)
    elif null:
        tf['/V'] = generic.NullObject()
    else:
        tf['/V'] = generic.pdf_string(value)
    w.update_container(tf)
    new_out = BytesIO()
    w.write(new_out)
    return new_out


def test_metadata_validation_errors():
    with pytest.raises(ValueError):
        signers.PdfSignatureMetadata(approval_fields=[])
    with pytest.raises(ValueError):
        signers.PdfSignatureMetadata(approval_fields=[''])
    with pytest.raises(ValueError):
        signers.PdfSignatureMetadata(approval_fields=['a', 'a'])
    with pytest.raises(ValueError):
        signers.PdfSignatureMetadata(approval_fields=[None])
    # None and omission are fine
    assert (
        signers.PdfSignatureMetadata(approval_fields=None).approval_fields
        is None
    )
    assert signers.PdfSignatureMetadata().approval_fields is None


def test_sign_without_approval_fields_writes_nothing():
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
    )
    _, emb = _latest_signature(out)
    assert APPROVAL_FIELDS_KEY not in emb.sig_object


def test_sign_with_approval_fields_records_statement():
    out = _sign(['TextField1'])
    _, emb = _latest_signature(out)
    assert read_approval_statement(emb.sig_object) == ['TextField1']


def test_sign_unknown_field_raises():
    with pytest.raises(SigningError):
        _sign(['NoSuchField'])


def test_sign_non_text_field_raises():
    # Sig1 is a signature field, not a text field
    with pytest.raises(SigningError):
        _sign(['Sig1'])


def test_sign_duplicate_text_field_name_raises():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    dup1 = w.add_object(
        generic.DictionaryObject(
            {
                generic.pdf_name('/FT'): generic.pdf_name('/Tx'),
                generic.pdf_name('/T'): generic.pdf_string('Dup'),
            }
        )
    )
    dup2 = w.add_object(
        generic.DictionaryObject(
            {
                generic.pdf_name('/FT'): generic.pdf_name('/Tx'),
                generic.pdf_name('/T'): generic.pdf_string('Dup'),
            }
        )
    )
    w.root['/AcroForm'] = generic.DictionaryObject(
        {generic.pdf_name('/Fields'): generic.ArrayObject([dup1, dup2])}
    )
    sig_fields.append_signature_field(
        w, sig_fields.SigFieldSpec('Sig1')
    )
    with pytest.raises(SigningError):
        signers.sign_pdf(
            w,
            signers.PdfSignatureMetadata(
                field_name='Sig1', approval_fields=['Dup']
            ),
            signer=FROM_CA,
        )


def test_sign_duplicate_nested_text_field_name_raises():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    # two distinct parents that each contain a child called 'Child',
    # yielding the same full name 'Parent.Child'
    parents = []
    for _ in range(2):
        parent_ref = w.add_object(
            generic.DictionaryObject(
                {generic.pdf_name('/T'): generic.pdf_string('Parent')}
            )
        )
        child_ref = w.add_object(
            generic.DictionaryObject(
                {
                    generic.pdf_name('/FT'): generic.pdf_name('/Tx'),
                    generic.pdf_name('/T'): generic.pdf_string('Child'),
                    generic.pdf_name('/Parent'): parent_ref,
                }
            )
        )
        parent_ref.get_object()['/Kids'] = generic.ArrayObject([child_ref])
        parents.append(parent_ref)
    w.root['/AcroForm'] = generic.DictionaryObject(
        {generic.pdf_name('/Fields'): generic.ArrayObject(parents)}
    )
    sig_fields.append_signature_field(
        w, sig_fields.SigFieldSpec('Sig1')
    )
    with pytest.raises(SigningError):
        signers.sign_pdf(
            w,
            signers.PdfSignatureMetadata(
                field_name='Sig1', approval_fields=['Parent.Child']
            ),
            signer=FROM_CA,
        )


def test_validation_argument_errors():
    out = _sign(['TextField1'])
    r = PdfFileReader(out)
    emb = r.embedded_signatures[0]
    for bad in ([], [''], ['a', 'a'], [42]):
        with pytest.raises(ValueError):
            validate_pdf_signature(
                emb,
                signer_validation_context=SIMPLE_V_CONTEXT(),
                required_approvals=bad,
                skip_diff=True,
            )


def test_no_approvals_requested_leaves_status_none():
    out = _sign(['TextField1'])
    r = PdfFileReader(out)
    emb = r.embedded_signatures[0]
    status = validate_pdf_signature(
        emb, signer_validation_context=SIMPLE_V_CONTEXT(), skip_diff=True
    )
    assert status.form_approvals is None
    assert status.bottom_line


def test_approved_untouched_field():
    out = _sign(['TextField1'])

    status = validate_pdf_signature(
        PdfFileReader(out).embedded_signatures[0],
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    assert status.form_approvals == {
        'TextField1': APPROVAL_STATUS_APPROVED
    }
    assert status.bottom_line
    assert 'FORM_APPROVALS_OK' in status.summary()


def test_prefilled_field_approved():
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))
    tf = w.root['/AcroForm']['/Fields'][1].get_object()
    tf['/V'] = generic.pdf_string('pre-filled')
    w.update_container(tf)
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1', approval_fields=['TextField1']
        ),
        signer=FROM_CA,
    )
    status = validate_pdf_signature(
        PdfFileReader(out).embedded_signatures[0],
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    assert status.form_approvals == {
        'TextField1': APPROVAL_STATUS_APPROVED
    }


def test_field_filled_after_signing_is_changed():
    out = _sign(['TextField1'])
    out = _set_text_field(out, "Some text")
    r = PdfFileReader(out)
    status = validate_pdf_signature(
        r.embedded_signatures[0],
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    assert status.form_approvals == {
        'TextField1': APPROVAL_STATUS_CHANGED
    }
    assert not status.bottom_line
    assert 'FORM_APPROVALS_FAILED' in status.summary()


def test_field_change_then_revert_still_changed():
    out = _sign(['TextField1'])
    out = _set_text_field(out, "first")
    out = _set_text_field(out, "second")
    out = _set_text_field(out, "first")
    r = PdfFileReader(out)
    status = validate_pdf_signature(
        r.embedded_signatures[0],
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    assert status.form_approvals == {
        'TextField1': APPROVAL_STATUS_CHANGED
    }


def test_empty_string_is_a_value():
    # empty string in a later revision while the original was unfilled
    out = _sign(['TextField1'])
    out = _set_text_field(out, "")
    r = PdfFileReader(out)
    status = validate_pdf_signature(
        r.embedded_signatures[0],
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    assert status.form_approvals == {
        'TextField1': APPROVAL_STATUS_CHANGED
    }


def test_null_and_missing_v_are_distinct_changes():
    out = _sign(['TextField1'])

    out_null = _set_text_field(out, None, null=True)
    status_null = validate_pdf_signature(
        PdfFileReader(out_null).embedded_signatures[0],
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    assert status_null.form_approvals == {
        'TextField1': APPROVAL_STATUS_CHANGED
    }

    out_missing = _set_text_field(out, None, delete=True)
    status_missing = validate_pdf_signature(
        PdfFileReader(out_missing).embedded_signatures[0],
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    # missing -> missing is still the same unfilled state
    assert status_missing.form_approvals == {
        'TextField1': APPROVAL_STATUS_APPROVED
    }


def test_unapproved_field_not_in_statement():
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))
    w.root['/AcroForm']['/Fields'].append(
        w.add_object(
            generic.DictionaryObject(
                {
                    generic.pdf_name('/FT'): generic.pdf_name('/Tx'),
                    generic.pdf_name('/T'): generic.pdf_string('TextField2'),
                }
            )
        )
    )
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1', approval_fields=['TextField1']
        ),
        signer=FROM_CA,
    )
    status = validate_pdf_signature(
        PdfFileReader(out).embedded_signatures[0],
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField2'],
        skip_diff=True,
    )
    assert status.form_approvals == {
        'TextField2': APPROVAL_STATUS_UNAPPROVED
    }
    assert not status.bottom_line


def test_signature_without_statement_reports_unapproved():
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
    )
    status = validate_pdf_signature(
        PdfFileReader(out).embedded_signatures[0],
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    assert status.form_approvals == {
        'TextField1': APPROVAL_STATUS_UNAPPROVED
    }


def test_untrusted_chain_marks_unverified():
    out = _sign(['TextField1'])
    r = PdfFileReader(out)
    emb = r.embedded_signatures[0]
    status = validate_pdf_signature(
        emb,
        signer_validation_context=NOTRUST_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    assert status.form_approvals == {
        'TextField1': APPROVAL_STATUS_UNVERIFIED
    }
    assert not status.bottom_line


def test_tampered_file_marks_unverified():
    out = _sign(['TextField1'])
    tampered = BytesIO(out.getvalue())
    tampered.seek(0x9D)
    tampered.write(b'4')
    tampered.seek(0)
    r = PdfFileReader(tampered)
    emb = r.embedded_signatures[0]
    status = validate_pdf_signature(
        emb,
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    assert not status.intact
    assert status.form_approvals == {
        'TextField1': APPROVAL_STATUS_UNVERIFIED
    }


def test_post_signing_signature_object_tamper_marks_unverified():
    out = _sign(['TextField1'])
    w = IncrementalPdfFileWriter(BytesIO(out.getvalue()))
    sig_obj = w.root['/AcroForm']['/Fields'][0].get_object()['/V'].get_object()
    sig_obj[APPROVAL_FIELDS_KEY] = generic.ArrayObject(
        [generic.TextStringObject('TextField1')]
    )
    w.update_container(sig_obj)
    tampered = BytesIO()
    w.write(tampered)

    r = PdfFileReader(tampered)
    emb = r.embedded_signatures[0]
    status = validate_pdf_signature(
        emb,
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    # the ByteRange digest still validates, but the signature object no
    # longer matches the signed revision
    assert status.intact
    assert status.form_approvals == {
        'TextField1': APPROVAL_STATUS_UNVERIFIED
    }


def test_replaced_signature_object_marks_unverified():
    out = _sign(['TextField1'])
    w = IncrementalPdfFileWriter(BytesIO(out.getvalue()))
    sig_field = w.root['/AcroForm']['/Fields'][0].get_object()
    old_sig = sig_field['/V'].get_object()
    # write a brand-new signature dictionary (different object number)
    new_sig = generic.DictionaryObject(dict(old_sig))
    new_ref = w.add_object(new_sig)
    sig_field['/V'] = new_ref
    w.update_container(sig_field)
    tampered = BytesIO()
    w.write(tampered)

    r = PdfFileReader(tampered)
    emb = r.embedded_signatures[0]
    status = validate_pdf_signature(
        emb,
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    assert status.form_approvals == {
        'TextField1': APPROVAL_STATUS_UNVERIFIED
    }


def test_replaced_field_object_marks_changed():
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))
    tf = w.root['/AcroForm']['/Fields'][1].get_object()
    tf['/V'] = generic.pdf_string('original')
    w.update_container(tf)
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1', approval_fields=['TextField1']
        ),
        signer=FROM_CA,
    )

    w2 = IncrementalPdfFileWriter(BytesIO(out.getvalue()))
    fields_arr = w2.root['/AcroForm']['/Fields']
    old_obj = fields_arr[1].get_object()
    new_obj = generic.DictionaryObject(dict(old_obj))
    new_ref = w2.add_object(new_obj)
    fields_arr[1] = new_ref
    w2.update_container(fields_arr)
    out2 = BytesIO()
    w2.write(out2)

    status = validate_pdf_signature(
        PdfFileReader(out2).embedded_signatures[0],
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    assert status.form_approvals == {
        'TextField1': APPROVAL_STATUS_CHANGED
    }


def test_other_field_changes_do_not_affect_approval():
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))
    tf1 = w.root['/AcroForm']['/Fields'][1].get_object()
    tf1['/V'] = generic.pdf_string('approved value')
    second = w.add_object(
        generic.DictionaryObject(
            {
                generic.pdf_name('/FT'): generic.pdf_name('/Tx'),
                generic.pdf_name('/T'): generic.pdf_string('Other'),
                generic.pdf_name('/V'): generic.pdf_string('other value'),
            }
        )
    )
    w.root['/AcroForm']['/Fields'].append(second)
    w.update_container(tf1)
    w.update_container(w.root['/AcroForm']['/Fields'])
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1', approval_fields=['TextField1']
        ),
        signer=FROM_CA,
    )

    # modify only the unapproved field
    w2 = IncrementalPdfFileWriter(BytesIO(out.getvalue()))
    other, _ = sig_fields.resolve_text_field(w2, 'Other')
    other['/V'] = generic.pdf_string('changed other')
    w2.update_container(other)
    out2 = BytesIO()
    w2.write(out2)

    status = validate_pdf_signature(
        PdfFileReader(out2).embedded_signatures[0],
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    assert status.form_approvals == {
        'TextField1': APPROVAL_STATUS_APPROVED
    }


def test_multiple_approval_fields_partial_failure():
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))
    second = w.add_object(
        generic.DictionaryObject(
            {
                generic.pdf_name('/FT'): generic.pdf_name('/Tx'),
                generic.pdf_name('/T'): generic.pdf_string('TextField2'),
            }
        )
    )
    w.root['/AcroForm']['/Fields'].append(second)
    w.update_container(w.root['/AcroForm']['/Fields'])
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1',
            approval_fields=['TextField1', 'TextField2'],
        ),
        signer=FROM_CA,
    )
    # change only TextField2
    w2 = IncrementalPdfFileWriter(BytesIO(out.getvalue()))
    tf2, _ = sig_fields.resolve_text_field(w2, 'TextField2')
    tf2['/V'] = generic.pdf_string('now filled')
    w2.update_container(tf2)
    out2 = BytesIO()
    w2.write(out2)

    status = validate_pdf_signature(
        PdfFileReader(out2).embedded_signatures[0],
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1', 'TextField2'],
        skip_diff=True,
    )
    assert status.form_approvals == {
        'TextField1': APPROVAL_STATUS_APPROVED,
        'TextField2': APPROVAL_STATUS_CHANGED,
    }
    assert not status.bottom_line


def test_hierarchical_field_name():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    parent_ref = w.add_object(
        generic.DictionaryObject(
            {generic.pdf_name('/T'): generic.pdf_string('Parent')}
        )
    )
    child_ref = w.add_object(
        generic.DictionaryObject(
            {
                generic.pdf_name('/FT'): generic.pdf_name('/Tx'),
                generic.pdf_name('/T'): generic.pdf_string('Child'),
                generic.pdf_name('/V'): generic.pdf_string('hello'),
                generic.pdf_name('/Parent'): parent_ref,
            }
        )
    )
    parent = parent_ref.get_object()
    parent['/Kids'] = generic.ArrayObject([child_ref])
    w.root['/AcroForm'] = generic.DictionaryObject(
        {generic.pdf_name('/Fields'): generic.ArrayObject([parent_ref])}
    )
    sig_fields.append_signature_field(
        w, sig_fields.SigFieldSpec('Sig1')
    )
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1', approval_fields=['Parent.Child']
        ),
        signer=FROM_CA,
    )
    status = validate_pdf_signature(
        PdfFileReader(out).embedded_signatures[0],
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['Parent.Child'],
        skip_diff=True,
    )
    assert status.form_approvals == {'Parent.Child': 'approved'}


def test_skip_diff_still_checks_approvals():
    out = _sign(['TextField1'])
    out = _set_text_field(out, "Some text")
    r = PdfFileReader(out)
    emb = r.embedded_signatures[0]
    status = validate_pdf_signature(
        emb,
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    assert status.diff_result is None
    assert status.form_approvals == {
        'TextField1': APPROVAL_STATUS_CHANGED
    }


def test_malformed_approval_statement_treated_as_missing():
    # directly exercise the statement reader with malformed dictionaries
    from pyhanko.sign.validation.approvals import (
        APPROVAL_FIELDS_KEY as KEY,
        read_approval_statement,
    )

    # not an array
    sig = generic.DictionaryObject({KEY: generic.pdf_string('nope')})
    assert read_approval_statement(sig) is None

    # array containing a non-string
    sig = generic.DictionaryObject(
        {KEY: generic.ArrayObject([generic.NumberObject(1)])}
    )
    assert read_approval_statement(sig) is None

    # well-formed
    sig = generic.DictionaryObject(
        {
            KEY: generic.ArrayObject(
                [
                    generic.TextStringObject('a'),
                    generic.ByteStringObject(
                        codecs.BOM_UTF16_BE + 'b'.encode('utf-16-be')
                    ),
                ]
            )
        }
    )
    assert read_approval_statement(sig) == ['a', 'b']

    # no entry at all
    assert read_approval_statement(generic.DictionaryObject()) is None


def test_indirect_v_value_is_resolved_and_compared():
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))
    tf = w.root['/AcroForm']['/Fields'][1].get_object()
    # store the /V value through an indirect object
    value_ref = w.add_object(generic.pdf_string('indirect value'))
    tf['/V'] = value_ref
    w.update_container(tf)
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1', approval_fields=['TextField1']
        ),
        signer=FROM_CA,
    )
    status = validate_pdf_signature(
        PdfFileReader(out).embedded_signatures[0],
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    assert status.form_approvals == {'TextField1': 'approved'}

    # changing the referenced object's contents must be detected
    w2 = IncrementalPdfFileWriter(BytesIO(out.getvalue()))
    tf2, _ = sig_fields.resolve_text_field(w2, 'TextField1')
    new_value_ref = w2.add_object(generic.pdf_string('changed indirect'))
    tf2['/V'] = new_value_ref
    w2.update_container(tf2)
    out2 = BytesIO()
    w2.write(out2)
    status2 = validate_pdf_signature(
        PdfFileReader(out2).embedded_signatures[0],
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    assert status2.form_approvals == {'TextField1': 'changed'}


def test_null_v_after_signing_marks_changed():
    out = _sign(['TextField1'])
    w = IncrementalPdfFileWriter(BytesIO(out.getvalue()))
    tf, _ = sig_fields.resolve_text_field(w, 'TextField1')
    tf['/V'] = generic.NullObject()
    w.update_container(tf)
    out2 = BytesIO()
    w.write(out2)
    status = validate_pdf_signature(
        PdfFileReader(out2).embedded_signatures[0],
        signer_validation_context=SIMPLE_V_CONTEXT(),
        required_approvals=['TextField1'],
        skip_diff=True,
    )
    assert status.form_approvals == {'TextField1': 'changed'}
    assert 'Form field approvals' in status.pretty_print_details()


def test_async_signing_separate_statements_per_pdf():
    async def main():
        signer = signers.SimpleSigner(
            signing_cert=FROM_CA.signing_cert,
            signing_key=FROM_CA.signing_key,
            cert_registry=FROM_CA.cert_registry,
        )
        pdf_signer = signers.PdfSigner(
            signers.PdfSignatureMetadata(
                field_name='Sig1', approval_fields=['TextField1']
            ),
            signer=signer,
        )

        async def sign_one():
            w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))
            return await pdf_signer.async_sign_pdf(w)

        out_a, out_b = await asyncio.gather(sign_one(), sign_one())
        for buf in (out_a, out_b):
            r = PdfFileReader(buf)
            status = await async_validate_pdf_signature(
                r.embedded_signatures[0],
                signer_validation_context=SIMPLE_V_CONTEXT(),
                required_approvals=['TextField1'],
                skip_diff=True,
            )
            assert status.form_approvals == {
                'TextField1': APPROVAL_STATUS_APPROVED
            }
            assert status.bottom_line

    asyncio.run(main())

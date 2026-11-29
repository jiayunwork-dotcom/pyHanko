"""
Tests for ``IncrementalPdfFileWriter(..., preserve_signatures=True)``.

This feature is meant to make it hard to accidentally invalidate signatures
that are already present in a PDF file when appending an incremental update
(typically a new signature) to it.
"""

import asyncio
from io import BytesIO

import pytest
from freezegun import freeze_time

from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.incremental_writer import (
    IncrementalPdfFileWriter,
    SignaturePreservationError,
)
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import fields, signers
from pyhanko.sign.fields import FieldMDPAction, FieldMDPSpec, MDPPerm
from pyhanko.sign.validation import validate_pdf_signature

from .samples import (
    MINIMAL,
    MINIMAL_TWO_FIELDS,
    PDF_DATA_DIR,
    read_all,
)
from .signing_commons import FROM_CA, SELF_SIGN, SIMPLE_V_CONTEXT

DOUBLE_SIG_FIXTURES = [
    'minimal-two-fields-signed-twice.pdf',
    'minimal-signed-twice-second-created.pdf',
    'minimal-signed-twice-both-created.pdf',
]


def _sign(writer, field_name, **kwargs):
    return signers.sign_pdf(
        writer,
        signers.PdfSignatureMetadata(field_name=field_name, **kwargs),
        signer=FROM_CA,
    )


def _sign_once(field_name='Sig1', **meta_kwargs):
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    return _sign(w, field_name, **meta_kwargs)


def _signature_snapshot(reader):
    return {
        s.field_name: (tuple(int(x) for x in s.byte_range), s.pkcs7_content)
        for s in reader.embedded_signatures
    }


@freeze_time('2020-11-01')
def test_append_signature_preserves_old_signature():
    out = _sign_once()
    old_sig = PdfFileReader(BytesIO(out.getvalue())).embedded_signatures[0]
    old_snapshot = (tuple(old_sig.byte_range), old_sig.pkcs7_content)

    out.seek(0)
    w = IncrementalPdfFileWriter(out, preserve_signatures=True)
    out2 = _sign(w, 'Sig2')

    # The output must start with the original bytes.
    assert out2.getvalue().startswith(out.getvalue())

    r = PdfFileReader(out2)
    sigs = {s.field_name: s for s in r.embedded_signatures}
    assert set(sigs) == {'Sig1', 'Sig2'}
    assert (tuple(sigs['Sig1'].byte_range), sigs['Sig1'].pkcs7_content) == (
        old_snapshot
    )
    # Both signatures must validate.
    for sig in sigs.values():
        status = validate_pdf_signature(sig, SIMPLE_V_CONTEXT())
        assert status.intact
        assert status.valid
        assert status.trusted


@freeze_time('2020-11-01')
def test_append_signature_output_stream():
    out = _sign_once()
    out.seek(0)
    w = IncrementalPdfFileWriter(out, preserve_signatures=True)
    dest = BytesIO()
    result = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig2'),
        signer=FROM_CA,
        output=dest,
    )
    # The returned stream should be the explicit destination.
    assert result is dest
    r = PdfFileReader(dest)
    assert [s.field_name for s in r.embedded_signatures] == ['Sig1', 'Sig2']


@freeze_time('2020-11-01')
def test_append_signature_in_place():
    out = _sign_once()
    out.seek(0)
    before = out.getvalue()
    w = IncrementalPdfFileWriter(out, preserve_signatures=True)
    signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig2'),
        signer=FROM_CA,
        in_place=True,
    )
    after = out.getvalue()
    assert after.startswith(before)
    r = PdfFileReader(out)
    assert [s.field_name for s in r.embedded_signatures] == ['Sig1', 'Sig2']


def test_async_sign_pdf_default_output():
    with freeze_time('2020-11-01'):
        out = _sign_once()

    async def _run():
        out.seek(0)
        w = IncrementalPdfFileWriter(out, preserve_signatures=True)
        signer = signers.PdfSigner(
            signers.PdfSignatureMetadata(field_name='Sig2'),
            signer=FROM_CA,
        )
        return await signer.async_sign_pdf(w)

    result = asyncio.run(_run())
    r = PdfFileReader(result)
    assert [s.field_name for s in r.embedded_signatures] == ['Sig1', 'Sig2']


@freeze_time('2020-11-01')
def test_no_changes_signing_rejected():
    out = _sign_once(
        certify=True, docmdp_permissions=MDPPerm.NO_CHANGES
    )
    out.seek(0)
    w = IncrementalPdfFileWriter(out, preserve_signatures=True)
    with pytest.raises(SignaturePreservationError) as exc_info:
        _sign(w, 'Sig2')
    assert 'Sig1' in str(exc_info.value)
    assert exc_info.value.field_name == 'Sig1'


@freeze_time('2020-11-01')
def test_fill_forms_certification_allows_signing():
    out = _sign_once(
        certify=True, docmdp_permissions=MDPPerm.FILL_FORMS
    )
    out.seek(0)
    w = IncrementalPdfFileWriter(out, preserve_signatures=True)
    out2 = _sign(w, 'Sig2')
    r = PdfFileReader(out2)
    assert [s.field_name for s in r.embedded_signatures] == ['Sig1', 'Sig2']


@freeze_time('2020-11-01')
def test_fieldmdp_locked_field_rejected():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_FIELDS))
    sp = fields.SigFieldSpec(
        'SigLock',
        box=(10, 74, 140, 134),
        field_mdp_spec=FieldMDPSpec(FieldMDPAction.INCLUDE, fields=['Sig2']),
        doc_mdp_update_value=MDPPerm.FILL_FORMS,
    )
    fields.append_signature_field(w, sp)
    out = _sign(w, 'SigLock')

    out.seek(0)
    w = IncrementalPdfFileWriter(out, preserve_signatures=True)
    dest = BytesIO(b'untouched')
    with pytest.raises(SignaturePreservationError) as exc_info:
        signers.sign_pdf(
            w,
            signers.PdfSignatureMetadata(field_name='Sig2'),
            signer=FROM_CA,
            output=dest,
        )
    assert exc_info.value.field_name == 'SigLock'
    assert dest.getvalue() == b'untouched'


@freeze_time('2020-11-01')
def test_fieldmdp_allows_unrelated_field():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_FIELDS))
    sp = fields.SigFieldSpec(
        'SigLock',
        box=(10, 74, 140, 134),
        field_mdp_spec=FieldMDPSpec(FieldMDPAction.INCLUDE, fields=['Sig1']),
        doc_mdp_update_value=MDPPerm.FILL_FORMS,
    )
    fields.append_signature_field(w, sp)
    out = _sign(w, 'SigLock')

    out.seek(0)
    w = IncrementalPdfFileWriter(out, preserve_signatures=True)
    out2 = _sign(w, 'Sig2')
    r = PdfFileReader(out2)
    assert {'SigLock', 'Sig2'} <= {s.field_name for s in r.embedded_signatures}


@freeze_time('2020-11-01')
def test_write_rejects_unexplained_change_without_output():
    out = _sign_once()
    out.seek(0)
    w = IncrementalPdfFileWriter(out, preserve_signatures=True)
    page = w.root['/Pages']['/Kids'][0].get_object()
    page['/Rotate'] = generic.NumberObject(90)
    w.update_container(page)

    dest = BytesIO()
    with pytest.raises(SignaturePreservationError) as exc_info:
        w.write(dest)
    assert 'Sig1' in str(exc_info.value)
    # Nothing may have been written to the destination.
    assert dest.getvalue() == b''


@freeze_time('2020-11-01')
def test_write_in_place_rejects_and_keeps_input():
    out = _sign_once()
    out.seek(0)
    before = out.getvalue()
    w = IncrementalPdfFileWriter(out, preserve_signatures=True)
    page = w.root['/Pages']['/Kids'][0].get_object()
    page['/Rotate'] = generic.NumberObject(90)
    w.update_container(page)

    with pytest.raises(SignaturePreservationError):
        w.write_in_place()
    assert out.getvalue() == before


@freeze_time('2020-11-01')
def test_overwriting_signature_object_rejected():
    out = _sign_once()
    out.seek(0)
    w = IncrementalPdfFileWriter(out, preserve_signatures=True)
    embedded = w.prev.embedded_signatures[0]
    sig_obj_ref = embedded.sig_field.raw_get('/V')
    sig_obj_ref.get_object()['/Reason'] = generic.pdf_string('tampered')
    w.mark_update(sig_obj_ref)

    dest = BytesIO()
    with pytest.raises(SignaturePreservationError) as exc_info:
        w.write(dest)
    assert exc_info.value.field_name == 'Sig1'
    assert dest.getvalue() == b''


@freeze_time('2020-11-01')
def test_later_signature_cannot_launder_violation():
    # First append a violating revision without the guard.
    out = _sign_once()
    out.seek(0)
    w = IncrementalPdfFileWriter(out)
    page = w.root['/Pages']['/Kids'][0].get_object()
    page['/Rotate'] = generic.NumberObject(90)
    w.update_container(page)
    tainted = BytesIO()
    w.write(tainted)

    # Adding a signature on top must not "repair" the earlier violation.
    tainted.seek(0)
    w = IncrementalPdfFileWriter(tainted, preserve_signatures=True)
    dest = BytesIO()
    with pytest.raises(SignaturePreservationError) as exc_info:
        signers.sign_pdf(
            w,
            signers.PdfSignatureMetadata(field_name='Sig2'),
            signer=FROM_CA,
            output=dest,
        )
    assert exc_info.value.field_name == 'Sig1'
    assert dest.getvalue() == b''


@pytest.mark.parametrize('fname', DOUBLE_SIG_FIXTURES)
@freeze_time('2021-01-05')
def test_append_to_double_signed_fixture(fname):
    data = read_all(f'{PDF_DATA_DIR}/{fname}')
    r = PdfFileReader(BytesIO(data))
    before = _signature_snapshot(r)

    w = IncrementalPdfFileWriter(BytesIO(data), preserve_signatures=True)
    out = _sign(w, 'ExtraSig')
    assert out.getvalue().startswith(data)

    after = _signature_snapshot(PdfFileReader(out))
    for name, snap in before.items():
        assert after[name] == snap


@freeze_time('2020-11-01')
def test_appended_signature_is_judged_on_filled_contents(monkeypatch):
    # Corrupt the CMS of the newly created signature after it has been
    # computed; the guard must judge the appended signature on its filled
    # /ByteRange and /Contents, and hence reject it.
    import pyhanko.sign.signers.pdf_byterange as pbr
    from asn1crypto import cms as _cms

    out = _sign_once()
    orig = pbr.PreparedByteRangeDigest.fill_with_cms

    def evil_fill(self, output, cms_data):
        der = bytearray(cms_data.dump())
        der[-1] ^= 0xFF
        return orig(self, output, _cms.ContentInfo.load(bytes(der)))

    monkeypatch.setattr(pbr.PreparedByteRangeDigest, 'fill_with_cms', evil_fill)

    out.seek(0)
    w = IncrementalPdfFileWriter(out, preserve_signatures=True)
    dest = BytesIO()
    with pytest.raises(SignaturePreservationError) as exc_info:
        signers.sign_pdf(
            w,
            signers.PdfSignatureMetadata(field_name='Sig2'),
            signer=FROM_CA,
            output=dest,
        )
    assert exc_info.value.field_name == 'Sig2'
    assert dest.getvalue() == b''


@freeze_time('2020-11-01')
def test_preserve_signatures_off_by_default():
    out = _sign_once()
    out.seek(0)
    # Without the flag, no checks happen, and a bogus update goes through.
    w = IncrementalPdfFileWriter(out)
    assert not w.preserve_signatures
    page = w.root['/Pages']['/Kids'][0].get_object()
    page['/Rotate'] = generic.NumberObject(90)
    w.update_container(page)
    dest = BytesIO()
    w.write(dest)
    assert dest.getvalue().startswith(out.getvalue())


@freeze_time('2020-11-01')
def test_preservation_does_not_require_trust():
    # A signature made with a self-signed signer can be preserved even though
    # no validation context trusts its certificate: the guard only checks
    # cryptographic integrity and modification policy, not chain trust.
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=SELF_SIGN,
    )
    out.seek(0)
    w = IncrementalPdfFileWriter(out, preserve_signatures=True)
    out2 = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig2'),
        signer=FROM_CA,
    )
    r = PdfFileReader(out2)
    assert [s.field_name for s in r.embedded_signatures] == ['Sig1', 'Sig2']


@freeze_time('2020-11-01')
def test_from_reader_preserve_signatures():
    out = _sign_once()
    out.seek(0)
    w = IncrementalPdfFileWriter.from_reader(
        PdfFileReader(out), preserve_signatures=True
    )
    assert w.preserve_signatures
    out2 = _sign(w, 'Sig2')
    r = PdfFileReader(out2)
    assert [s.field_name for s in r.embedded_signatures] == ['Sig1', 'Sig2']

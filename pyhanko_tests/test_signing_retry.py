"""
Tests for retrying a failed signing attempt on an
``IncrementalPdfFileWriter(..., preserve_signatures=True)``.

A signing attempt that fails before its (already checked) output is committed
to the destination stream must be fully reversible: the fields and page parts
it created are withdrawn, empty fields it used become empty again, and any
form edits that predated the attempt are retained. The same writer and signer
can then be reused for a successful attempt.
"""

import asyncio
from io import BytesIO

import pytest
from freezegun import freeze_time

from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import fields, signers
from pyhanko.sign.general import SigningError
from pyhanko.sign.validation import (
    async_validate_pdf_signature,
    validate_pdf_signature,
)

from .samples import MINIMAL
from .signing_commons import FROM_CA, SIMPLE_V_CONTEXT


def _sign_sig1_bytes() -> bytes:
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
    )
    return out.getvalue()


# A document carrying one valid signature, prepared at import time (i.e.
# outside of any running event loop) so both sync and async tests can reuse it.
with freeze_time('2020-11-01'):
    _SIGNED_ONCE_BYTES = _sign_sig1_bytes()


def _signed_bytes():
    return BytesIO(_SIGNED_ONCE_BYTES)


def _preserving_writer(out):
    return IncrementalPdfFileWriter(out, preserve_signatures=True)


def _empty_field_names(handler):
    return {
        fq_name
        for fq_name, _, _ in fields.enumerate_sig_fields(
            handler, filled_status=False
        )
    }


def _field_ref(handler, name):
    for fq_name, _, ref in fields.enumerate_sig_fields(handler, with_name=name):
        if fq_name == name:
            return ref
    raise KeyError(name)


def _assert_both_sigs_validate(out):
    # The test CA certificates are long expired, so judge everything as of
    # the (frozen) signing date.
    with freeze_time('2020-11-03'):
        r = PdfFileReader(out)
        sigs = {s.field_name: s for s in r.embedded_signatures}
        assert set(sigs) == {'Sig1', 'Sig2'}
        for sig in sigs.values():
            status = validate_pdf_signature(sig, SIMPLE_V_CONTEXT())
            assert status.intact
            assert status.valid
            assert status.trusted, (sig.field_name, status.summary())
    return r


async def _assert_both_sigs_validate_async(out):
    with freeze_time('2020-11-03'):
        r = PdfFileReader(out)
        sigs = {s.field_name: s for s in r.embedded_signatures}
        assert set(sigs) == {'Sig1', 'Sig2'}
        for sig in sigs.values():
            status = await async_validate_pdf_signature(
                sig, SIMPLE_V_CONTEXT()
            )
            assert status.intact
            assert status.valid
            assert status.trusted, (sig.field_name, status.summary())
    return r


# ---------------------------------------------------------------------------
# sync entry points
# ---------------------------------------------------------------------------


@freeze_time('2020-11-01')
def test_failed_signing_rolls_back_new_field_and_preserves_prior_edit():
    out = _signed_bytes()
    original_bytes = out.getvalue()
    out.seek(0)
    w = _preserving_writer(out)

    # A form edit made before the signing call must survive the rollback.
    fields.append_signature_field(w, fields.SigFieldSpec('LeftoverField'))
    leftover_ref = _field_ref(w, 'LeftoverField')
    assert _empty_field_names(w) == {'LeftoverField'}

    dest = BytesIO(b'untouched')
    with pytest.raises(SigningError, match='Final ByteRange payload'):
        signers.sign_pdf(
            w,
            signers.PdfSignatureMetadata(field_name='Sig2'),
            signer=FROM_CA,
            bytes_reserved=2,
            output=dest,
        )

    # Neither the input nor the destination stream was modified.
    assert w.prev.stream.getvalue() == original_bytes
    assert dest.getvalue() == b'untouched'

    # The field created by the failed attempt is gone, while the earlier
    # edit is still present, and a reference taken before the call still
    # resolves to the same field object.
    assert _empty_field_names(w) == {'LeftoverField'}
    assert leftover_ref.get_object()['/T'] == 'LeftoverField'

    # Writing the writer now must produce a document equivalent to one that
    # never saw the failed signing attempt.
    pristine = _preserving_writer(BytesIO(original_bytes))
    fields.append_signature_field(
        pristine, fields.SigFieldSpec('LeftoverField')
    )
    pristine_out, rolled_back_out = BytesIO(), BytesIO()
    pristine.write(pristine_out)
    w.write(rolled_back_out)

    for blob in (pristine_out.getvalue(), rolled_back_out.getvalue()):
        r = PdfFileReader(BytesIO(blob))
        assert _empty_field_names(r) == {'LeftoverField'}
        assert [s.field_name for s in r.embedded_signatures] == ['Sig1']
        assert r.root['/AcroForm']['/Fields'][-1].get_object()['/T'] == (
            'LeftoverField'
        )
        page = r.root['/Pages']['/Kids'][0].get_object()
        annot_names = [
            annot.get_object().get('/T') for annot in page['/Annots']
        ]
        assert 'LeftoverField' in annot_names
        assert 'Sig2' not in annot_names


@freeze_time('2020-11-01')
def test_failed_signing_empties_used_existing_field_again():
    out = _signed_bytes()
    out.seek(0)
    w = _preserving_writer(out)
    fields.append_signature_field(w, fields.SigFieldSpec('Sig2'))
    sig2_ref = _field_ref(w, 'Sig2')

    with pytest.raises(SigningError, match='Final ByteRange payload'):
        signers.sign_pdf(
            w,
            signers.PdfSignatureMetadata(field_name='Sig2'),
            signer=FROM_CA,
            bytes_reserved=2,
        )

    # The same field reference must now resolve to an empty field again.
    assert sig2_ref.get_object().get('/V') is None
    assert _empty_field_names(w) == {'Sig2'}

    # Retry into the same field on the same writer: only one new signature.
    out2 = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig2'),
        signer=FROM_CA,
    )
    _assert_both_sigs_validate(out2)


@freeze_time('2020-11-01')
def test_retry_after_undersized_placeholder_explicit_output():
    out = _signed_bytes()
    original_bytes = out.getvalue()
    out.seek(0)
    w = _preserving_writer(out)
    fields.append_signature_field(w, fields.SigFieldSpec('LeftoverField'))

    dest = BytesIO()
    with pytest.raises(SigningError):
        signers.sign_pdf(
            w,
            signers.PdfSignatureMetadata(field_name='Sig2'),
            signer=FROM_CA,
            bytes_reserved=2,
            output=dest,
        )
    assert dest.getvalue() == b''
    assert w.prev.stream.getvalue() == original_bytes

    # Reuse the same signer and writer; this time let pyHanko size the
    # placeholder itself.
    out2 = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig2'),
        signer=FROM_CA,
        output=dest,
    )
    assert out2 is dest
    r = _assert_both_sigs_validate(out2)
    # The prior edit is still there, on top of the two signatures.
    assert _empty_field_names(r) == {'LeftoverField'}


@freeze_time('2020-11-01')
def test_retry_after_undersized_placeholder_in_place():
    out = _signed_bytes()
    original_bytes = out.getvalue()
    out.seek(0)
    w = _preserving_writer(out)
    fields.append_signature_field(w, fields.SigFieldSpec('LeftoverField'))

    with pytest.raises(SigningError):
        signers.sign_pdf(
            w,
            signers.PdfSignatureMetadata(field_name='Sig2'),
            signer=FROM_CA,
            bytes_reserved=2,
            in_place=True,
        )
    assert out.getvalue() == original_bytes

    signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig2'),
        signer=FROM_CA,
        in_place=True,
    )
    assert out.getvalue().startswith(original_bytes)
    r = _assert_both_sigs_validate(out)
    assert _empty_field_names(r) == {'LeftoverField'}


# ---------------------------------------------------------------------------
# async entry point, including cancellation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_retry_after_undersized_placeholder():
    out = _signed_bytes()
    original_bytes = out.getvalue()
    out.seek(0)
    w = _preserving_writer(out)
    fields.append_signature_field(w, fields.SigFieldSpec('LeftoverField'))

    signer = signers.PdfSigner(
        signers.PdfSignatureMetadata(field_name='Sig2'),
        signer=FROM_CA,
    )
    with freeze_time('2020-11-02'):
        with pytest.raises(SigningError):
            await signer.async_sign_pdf(w, bytes_reserved=2)
    assert w.prev.stream.getvalue() == original_bytes
    assert _empty_field_names(w) == {'LeftoverField'}

    with freeze_time('2020-11-03'):
        out2 = await signer.async_sign_pdf(w)
    r = await _assert_both_sigs_validate_async(out2)
    assert _empty_field_names(r) == {'LeftoverField'}


@pytest.mark.asyncio
async def test_async_cancellation_rolls_back_and_is_retryable():
    out = _signed_bytes()
    original_bytes = out.getvalue()
    out.seek(0)
    w = _preserving_writer(out)
    fields.append_signature_field(w, fields.SigFieldSpec('LeftoverField'))

    real_async_sign = FROM_CA.async_sign
    first_attempt = {'cancelled': False}

    async def cancelling_async_sign(digest, *args, **kwargs):
        if not first_attempt['cancelled'] and not kwargs.get('dry_run'):
            first_attempt['cancelled'] = True
            raise asyncio.CancelledError
        return await real_async_sign(digest, *args, **kwargs)

    FROM_CA.async_sign = cancelling_async_sign
    try:
        signer = signers.PdfSigner(
            signers.PdfSignatureMetadata(field_name='Sig2'),
            signer=FROM_CA,
        )
        with freeze_time('2020-11-02'):
            with pytest.raises(asyncio.CancelledError):
                await signer.async_sign_pdf(w, in_place=True)
        assert first_attempt['cancelled']
        assert out.getvalue() == original_bytes
        # The cancellation rolled the attempt back just like an exception.
        assert _empty_field_names(w) == {'LeftoverField'}

        with freeze_time('2020-11-03'):
            out2 = await signer.async_sign_pdf(w)
    finally:
        FROM_CA.async_sign = real_async_sign

    r = await _assert_both_sigs_validate_async(out2)
    assert _empty_field_names(r) == {'LeftoverField'}


# ---------------------------------------------------------------------------
# without preserve_signatures, behaviour is unchanged
# ---------------------------------------------------------------------------


@freeze_time('2020-11-01')
def test_no_rollback_without_signature_preservation():
    out = _signed_bytes()
    out.seek(0)
    w = IncrementalPdfFileWriter(out)
    with pytest.raises(SigningError):
        signers.sign_pdf(
            w,
            signers.PdfSignatureMetadata(field_name='Sig2'),
            signer=FROM_CA,
            bytes_reserved=2,
        )
    # Without the guard, the failed attempt leaves its half-filled field
    # behind (historical behaviour, deliberately unchanged).
    filled = {
        fq_name
        for fq_name, _, _ in fields.enumerate_sig_fields(
            w, filled_status=True
        )
    }
    assert 'Sig2' in filled

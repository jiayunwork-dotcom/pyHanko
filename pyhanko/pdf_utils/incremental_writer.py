"""
Utility for writing incremental updates to existing PDF files.
"""

import copy
import os
import tempfile
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple, Union

from . import generic, misc
from .crypt import EnvelopeKeyDecrypter
from .generic import pdf_name
from .metadata.model import DocumentMetadata
from .reader import PdfFileReader, parse_catalog_version
from .writer import BasePdfFileWriter

__all__ = ['IncrementalPdfFileWriter', 'SignaturePreservationError']


class _SigningStateSnapshot:
    """
    Deep snapshot of the in-memory state of an
    :class:`.IncrementalPdfFileWriter`, used to roll back a failed signing
    attempt so that the same writer can be reused.

    Only the state managed by the writer itself is recorded; the input
    document and the reader attached to the writer are never modified by the
    signing workflow.
    """

    def __init__(self, writer: 'IncrementalPdfFileWriter'):
        self.writer = writer
        # The memo makes sure that references to the writer itself and to the
        # underlying reader (which lives outside the writer's mutable state)
        # are preserved verbatim instead of being deep-copied.
        memo = {id(writer): writer, id(writer.prev): writer.prev}

        def snapshot(value):
            return copy.deepcopy(value, memo)

        # Object-level state: newly added objects, overrides of existing
        # objects, allocated-but-unpopulated object IDs and object streams.
        self.objects: Dict[Tuple[int, int], generic.PdfObject] = snapshot(
            writer.objects
        )
        self.object_streams: List = snapshot(writer.object_streams)
        self.objs_in_streams: Dict[int, generic.PdfObject] = snapshot(
            writer.objs_in_streams
        )
        self._allocated_placeholders: Set[int] = set(
            writer._allocated_placeholders
        )
        self._lastobj_id: int = writer._lastobj_id

        # The reader caches every indirect object it parses, and objects marked
        # for an incremental update are updated *in place* in that cache (the
        # writer references the very same instances). A failed attempt can
        # therefore also leave residue on the reader side, which must be
        # rolled back together with the writer's own state.
        self.reader_resolved_objects: Dict[
            Tuple[int, int], generic.PdfObject
        ] = snapshot(writer.prev.resolved_objects)

        # Structural state.
        #
        # The trailer object itself is shared with the underlying reader, so
        # it must not be replaced on rollback; only the writer-owned part of
        # it (the "_new_changes" dictionary) is snapshotted.
        self.trailer = writer.trailer
        self.trailer_new_changes = snapshot(writer.trailer._new_changes)
        self._root = snapshot(writer._root)
        self._info = snapshot(writer._info)
        self._document_id = snapshot(writer._document_id)
        self._encrypt = snapshot(writer._encrypt)
        self.output_version = writer.output_version
        self.digest_aware_write: bool = writer.digest_aware_write

        # Metadata.
        self._meta: DocumentMetadata = snapshot(writer._meta)

        # Font engines may carry external resources (font files, shaping
        # libraries) that do not necessarily support deep copying, and they
        # are not part of the PDF object graph proper; keep them by reference.
        # They are only consulted while writing, never during signing setup.
        self._font_resources = writer._font_resources

    def restore(self):
        """
        Put the writer back in the state it was in when this snapshot was
        taken.
        """
        writer = self.writer
        writer.objects = self.objects
        writer.object_streams = self.object_streams
        writer.objs_in_streams = self.objs_in_streams
        writer._allocated_placeholders = self._allocated_placeholders
        writer._lastobj_id = self._lastobj_id

        # Undo any in-place mutations made to cached objects in the reader.
        writer.prev.resolved_objects = self.reader_resolved_objects

        # Restore the writer-owned part of the trailer in place. The trailer
        # object itself is shared with the reader and must stay identical.
        writer.trailer = self.trailer
        writer.trailer._new_changes = self.trailer_new_changes
        writer._root = self._root
        writer._info = self._info
        writer._document_id = self._document_id
        writer._encrypt = self._encrypt
        writer.output_version = self.output_version
        writer.digest_aware_write = self.digest_aware_write

        writer._meta = self._meta
        writer._font_resources = self._font_resources


class SignaturePreservationError(misc.PdfWriteError):
    """
    Raised when an incremental update would invalidate one or more signatures
    that were already present in the original document.

    The error message identifies the signature field (by its fully qualified
    name) that would be affected; the same name is available from the
    :attr:`field_name` attribute.
    """

    def __init__(self, msg: str, field_name: Optional[str] = None):
        self._field_name = field_name
        super().__init__(msg)

    @property
    def field_name(self) -> Optional[str]:
        """
        :return:
            The name of the signature field that triggered the error, if
            available.
        """
        return self._field_name


@dataclass(frozen=True)
class _PreservedSignature:
    """
    Internal snapshot of a signature encountered in the original document.

    Only the properties needed to check that the signature survives the
    update are recorded here.
    """

    field_name: str
    byte_range: Tuple[int, ...]
    contents: bytes
    signed_revision: int
    sig_object_type: str = '/Sig'
    doc_mdp: Optional[object] = None


class _PreservationSuspension:
    """
    Context manager that temporarily disables the signature preservation
    checks on a writer.
    """

    def __init__(self, writer: 'IncrementalPdfFileWriter'):
        self.writer = writer

    def __enter__(self):
        self.writer._preserve_signatures_suspended += 1
        return self.writer

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.writer._preserve_signatures_suspended -= 1
        return False


class IncrementalPdfFileWriter(BasePdfFileWriter):
    """Class to incrementally update existing files.

    This :class:`~.writer.BasePdfFileWriter` subclass encapsulates a
    :class:`~.reader.PdfFileReader` instance in addition to exposing an
    interface to add and modify PDF objects.

    Incremental updates to a PDF file append modifications to the end of the
    file. This is critical when the original file contents are not to be
    modified directly (e.g. when it contains digital signatures).
    It has the additional advantage of providing an automatic audit trail of
    sorts.

    :param input_stream:
        Input stream to read current revision from.
    :param strict:
        Ingest the source file in strict mode. The default is ``True``.
    :param prev:
        Explicitly pass in a PDF reader. This parameter is internal API.
    :param preserve_signatures:
        If ``True``, pyHanko verifies that the incremental update does not
        invalidate any signatures that were already present in the input
        document, *before* any bytes are written to the destination.

        Concretely, every signature that is readable when the writer is
        constructed must still be retrievable under its original field name
        afterwards, with an unchanged ``/ByteRange`` and ``/Contents`` entry.
        In addition, each such signature must still cover its entire
        revision, its digest and CMS signature must verify (without relying
        on certificate chain trust or validity), and the revisions appended
        by this writer must be compatible with the ``/DocMDP`` and
        ``/FieldMDP`` policies attached to the signature. The latter check
        uses pyHanko's default difference analysis policy.

        If any of these checks fail, a :class:`.SignaturePreservationError`
        is raised (identifying the offending signature field) and neither the
        input stream (when writing in place) nor the designated output stream
        is modified. This applies to :meth:`write`, :meth:`write_in_place`,
        and to signing operations performed with
        :class:`~pyhanko.sign.signers.PdfSigner` on this writer (including
        ``in_place=True``).

        When a signing operation fails for another reason (e.g. because the
        signature placeholder was allocated too small) or the signing
        coroutine is cancelled before its checked output is committed, any
        signature field, page annotation or other object the attempt created
        is withdrawn again, and empty fields it used become empty again.
        Form edits made before the call are left untouched, and the same
        writer can be reused to retry the signing operation.

        This setting only performs checks; it does not prevent the caller
        from overwriting signature fields or other objects as such.

        .. note::
            This is intended for unencrypted documents that already contain
            certification or approval signatures, and that are being extended
            with an ordinary CMS signature.

        .. versionadded:: 0.27.0
    """

    IO_CHUNK_SIZE = 4096
    _force_write_when_empty = False

    def __init__(
        self,
        input_stream,
        prev: Optional[PdfFileReader] = None,
        strict=True,
        preserve_signatures: bool = False,
    ):
        self.input_stream = input_stream
        if prev is None:
            prev = PdfFileReader(input_stream, strict=strict)
        self.prev = prev
        self.trailer = trailer = prev.trailer
        root_ref = trailer.raw_get('/Root')
        try:
            info_ref = trailer.raw_get('/Info')
        except KeyError:
            # rare, but it can happen. /Info is not a required entry
            info_ref = None
        document_id = self.__class__._handle_id(prev)
        super().__init__(
            root_ref,
            info_ref,
            document_id,
            obj_id_start=trailer['/Size'],
            stream_xrefs=prev.has_xref_stream,
        )
        if self._info is not None:
            self.trailer['/Info'] = self._info
        self._resolves_objs_from = (self, prev)
        input_ver = self.prev.input_version
        if input_ver > self.output_version:
            self.output_version = input_ver
        self.ensure_output_version(self.__class__.output_version)

        self.security_handler = prev.security_handler
        if self.security_handler is not None:
            self._encrypt = prev.trailer.raw_get("/Encrypt")

        self._preserve_signatures = bool(preserve_signatures)
        self._preserve_signatures_suspended = 0
        # Snapshot the signatures that are readable at construction time.
        # Important: the write-time guard must judge the document as it was
        # presented to us, not as it may have been mutated in memory since.
        self._preserved_signatures: List[_PreservedSignature] = []
        if self._preserve_signatures:
            self._preserved_signatures = self._snapshot_signatures()

    @classmethod
    def from_reader(
        cls,
        reader: PdfFileReader,
        *,
        preserve_signatures: bool = False,
    ) -> 'IncrementalPdfFileWriter':
        """
        Instantiate an incremental writer from a PDF file reader.

        :param reader:
            A :class:`.PdfFileReader` object with a PDF to extend.
        :param preserve_signatures:
            Whether to enforce signature preservation; see the main class
            documentation.
        """

        return cls(
            reader.stream,
            prev=reader,
            preserve_signatures=preserve_signatures,
        )

    # ------------------------------------------------------------------
    # Signature preservation: public surface
    # ------------------------------------------------------------------

    @property
    def preserve_signatures(self) -> bool:
        """
        Whether this writer enforces signature preservation.

        See the class documentation for details.
        """
        return self._preserve_signatures

    @property
    def signature_preservation_requested(self) -> bool:
        """
        Whether this writer was asked to preserve signatures and actually
        found any in the input document.
        """
        return self._preserve_signatures and bool(self._preserved_signatures)

    def suspend_signature_preservation(self) -> _PreservationSuspension:
        """
        Return a context manager that temporarily disables the signature
        preservation checks on this writer.

        This is internal API, used by pyHanko's signing code to stage the
        complete signed document before the final check is performed.
        """
        return _PreservationSuspension(self)

    def snapshot_signing_state(self) -> _SigningStateSnapshot:
        """
        Take a snapshot of the writer's current in-memory state, so that a
        failed signing attempt can be rolled back with
        :meth:`restore_signing_state`.

        This is internal API, used by :class:`~pyhanko.sign.signers.PdfSigner`
        to make signing operations retryable on writers that enforce
        signature preservation.

        :return:
            An opaque snapshot object. Pass it back to
            :meth:`restore_signing_state` to restore the captured state.
        """
        return _SigningStateSnapshot(self)

    def restore_signing_state(self, snapshot: _SigningStateSnapshot):
        """
        Restore the writer's in-memory state from a snapshot previously taken
        with :meth:`snapshot_signing_state`.

        Any objects, form fields, page annotations and references created
        after the snapshot was taken are discarded, while the edits present at
        snapshot time are reinstated. Indirect references handed out before the
        snapshot keep working and keep resolving to the same fields.

        This is internal API.

        :param snapshot:
            A snapshot returned by :meth:`snapshot_signing_state`.
        """
        if snapshot.writer is not self:
            raise ValueError(
                "Cannot restore a signing state snapshot taken on a different "
                "writer."
            )
        snapshot.restore()

    def _signature_preservation_active(self) -> bool:
        return (
            self.signature_preservation_requested
            and self._preserve_signatures_suspended == 0
        )

    def _snapshot_signatures(self) -> List[_PreservedSignature]:
        """
        Take a snapshot of all signatures currently readable from the input
        document.
        """

        from pyhanko.sign.fields import enumerate_sig_fields
        from pyhanko.sign.validation.pdf_embedded import (
            EmbeddedPdfSignature,
            extract_contents,
        )

        try:
            sig_fields = list(
                enumerate_sig_fields(self.prev, filled_status=True)
            )
        except Exception as e:  # pragma: nocover
            raise SignaturePreservationError(
                f"Could not enumerate the signatures in the input document: "
                f"{e}"
            ) from e

        result = []
        for fq_name, _sig_obj, sig_field_ref in sig_fields:
            sig_field = sig_field_ref.get_object()
            try:
                embedded = EmbeddedPdfSignature(self.prev, sig_field, fq_name)
            except Exception as e:
                raise SignaturePreservationError(
                    f"Could not read signature field {fq_name!r} in the "
                    f"input document: {e}",
                    field_name=fq_name,
                ) from e
            byte_range = tuple(int(x) for x in embedded.byte_range)
            contents = extract_contents(embedded.sig_object)
            try:
                doc_mdp = embedded.docmdp_level
            except Exception:  # pragma: nocover
                doc_mdp = None
            result.append(
                _PreservedSignature(
                    field_name=fq_name,
                    byte_range=byte_range,
                    contents=contents,
                    signed_revision=embedded.signed_revision,
                    sig_object_type=embedded.sig_object_type,
                    doc_mdp=doc_mdp,
                )
            )
        return result

    # ------------------------------------------------------------------
    # Signature preservation: staging & verification
    # ------------------------------------------------------------------

    @staticmethod
    def _open_staging_stream():
        # A temporary file avoids having to hold the entire input/output in
        # memory. It is seekable and binary, as required by the PDF machinery.
        return tempfile.TemporaryFile(mode='w+b')

    def _render_staged_document(self, staging):
        """
        Render the complete updated document (original bytes + update) to
        ``staging``, with the preservation checks suspended.
        """

        with self.suspend_signature_preservation():
            if self._need_mac_on_write:
                from pyhanko.pdf_utils.crypt import pdfmac

                pdfmac.add_standalone_mac(self, output=staging)
            else:
                self._write(staging)

    @staticmethod
    def _copy_staged(staging, dest, max_read=None):
        staging.seek(0)
        misc.chunked_write(
            bytearray(IncrementalPdfFileWriter.IO_CHUNK_SIZE),
            staging,
            dest,
            max_read=max_read,
        )

    def _verify_staged_document(
        self, staging, *, verify_new_signatures: bool
    ):
        """
        Verify the staged document against the signature preservation
        contract.

        :param staging:
            Seekable, readable binary stream containing the complete output.
        :param verify_new_signatures:
            If ``True``, signatures that are present in the staged document
            but not in the original snapshot (i.e. signatures appended by
            this operation) are verified as well. This is required for
            signing operations, where the appended signature must be judged
            on its fully populated ``/ByteRange`` and ``/Contents``.
        """

        staging.seek(0)
        try:
            staged_reader = PdfFileReader(staging, strict=False)
        except Exception as e:
            raise SignaturePreservationError(
                f"The updated document could not be read back for "
                f"verification: {e}"
            ) from e
        self._verify_staged_reader(
            staged_reader, verify_new_signatures=verify_new_signatures
        )

    def _verify_staged_reader(self, staged_reader, *, verify_new_signatures):
        from pyhanko.sign.fields import enumerate_sig_fields
        from pyhanko.sign.validation.pdf_embedded import (
            EmbeddedPdfSignature,
            extract_contents,
        )

        # Index all filled signature fields in the staged document.
        staged_fields = {}
        try:
            for fq_name, _sig_obj, sig_field_ref in enumerate_sig_fields(
                staged_reader, filled_status=True
            ):
                staged_fields.setdefault(fq_name, []).append(sig_field_ref)
        except Exception as e:
            raise SignaturePreservationError(
                f"Could not enumerate the signatures in the updated "
                f"document: {e}"
            ) from e

        preserved_names = {p.field_name for p in self._preserved_signatures}

        for preserved in self._preserved_signatures:
            name = preserved.field_name
            refs = staged_fields.get(name, [])
            if len(refs) != 1:
                raise SignaturePreservationError(
                    f"The signature in field {name!r} is no longer uniquely "
                    f"identifiable in the updated document.",
                    field_name=name,
                )
            sig_field = refs[0].get_object()
            try:
                embedded = EmbeddedPdfSignature(
                    staged_reader, sig_field, name
                )
            except Exception as e:
                raise SignaturePreservationError(
                    f"Could not read the signature in field {name!r} after "
                    f"the update: {e}",
                    field_name=name,
                ) from e

            if tuple(int(x) for x in embedded.byte_range) != (
                preserved.byte_range
            ):
                raise SignaturePreservationError(
                    f"The /ByteRange of the signature in field {name!r} "
                    f"changed in the updated document.",
                    field_name=name,
                )
            if extract_contents(embedded.sig_object) != preserved.contents:
                raise SignaturePreservationError(
                    f"The /Contents of the signature in field {name!r} "
                    f"changed in the updated document.",
                    field_name=name,
                )

            self._verify_embedded_signature(
                embedded,
                field_name=name,
                require_policy_compliance=True,
            )

        if verify_new_signatures:
            for name, refs in staged_fields.items():
                if name in preserved_names:
                    continue
                if len(refs) != 1:
                    raise SignaturePreservationError(
                        f"The newly added signature in field {name!r} is not "
                        f"uniquely identifiable.",
                        field_name=name,
                    )
                sig_field = refs[0].get_object()
                try:
                    embedded = EmbeddedPdfSignature(
                        staged_reader, sig_field, name
                    )
                except Exception as e:
                    raise SignaturePreservationError(
                        f"Could not read the newly added signature in field "
                        f"{name!r}: {e}",
                        field_name=name,
                    ) from e
                self._verify_embedded_signature(
                    embedded,
                    field_name=name,
                    require_policy_compliance=True,
                )

    def _verify_embedded_signature(
        self,
        embedded,
        *,
        field_name: str,
        require_policy_compliance: bool,
    ):
        """
        Verify a single embedded signature against the staged document:
        cryptographic integrity, coverage, and (optionally) the
        DocMDP/FieldMDP policy governing revisions after it.
        """

        from pyhanko.sign.validation.status import SignatureCoverageLevel

        self._assert_signature_integrity(embedded, field_name)

        # The signature must at least cover the revision it was created in.
        try:
            coverage = embedded.evaluate_signature_coverage()
        except Exception as e:
            raise SignaturePreservationError(
                f"Could not evaluate the coverage of the signature in field "
                f"{field_name!r}: {e}",
                field_name=field_name,
            ) from e
        # Cache the coverage; evaluate_modifications() relies on it.
        embedded.coverage = coverage
        if coverage < SignatureCoverageLevel.ENTIRE_REVISION:
            raise SignaturePreservationError(
                f"The signature in field {field_name!r} does not cover its "
                f"entire revision in the updated document.",
                field_name=field_name,
            )

        if not require_policy_compliance:
            return

        from pyhanko.sign.diff_analysis import (
            DEFAULT_DIFF_POLICY,
            DiffResult,
            ModificationLevel,
        )

        try:
            diff_result = embedded.evaluate_modifications(DEFAULT_DIFF_POLICY)
        except Exception as e:
            raise SignaturePreservationError(
                f"Could not analyse the modifications following the "
                f"signature in field {field_name!r}: {e}",
                field_name=field_name,
            ) from e

        if not isinstance(diff_result, DiffResult):
            # SuspiciousModification (or a comparable error object)
            raise SignaturePreservationError(
                f"The update is not compatible with the signature in field "
                f"{field_name!r}: {diff_result}",
                field_name=field_name,
            )

        mod_level = diff_result.modification_level
        if mod_level == ModificationLevel.OTHER:
            raise SignaturePreservationError(
                f"The update is not compatible with the signature in field "
                f"{field_name!r}: it contains modifications that are not "
                f"permitted by the difference policy.",
                field_name=field_name,
            )

        doc_mdp = embedded.docmdp_level
        if doc_mdp is not None and mod_level.value > doc_mdp.value:
            raise SignaturePreservationError(
                f"The update is not permitted by the DocMDP policy of the "
                f"signature in field {field_name!r}.",
                field_name=field_name,
            )

    def _assert_signature_integrity(self, embedded, field_name: str):
        """
        Check that the signature's document digest matches its CMS contents,
        and that the CMS signature itself verifies.

        This deliberately does not perform any certificate chain or validity
        checks; trust is out of scope for signature preservation.
        """

        from cryptography.hazmat.primitives import hashes

        from pyhanko.sign.general import (
            extract_certificate_info,
            extract_signer_info,
            get_pyca_cryptography_hash,
        )
        from pyhanko.sign.validation.generic_cms import (
            validate_sig_integrity,
        )

        signed_data = embedded.signed_data
        try:
            signer_info = extract_signer_info(signed_data)
            cert = extract_certificate_info(signed_data).signer_cert
        except Exception as e:
            raise SignaturePreservationError(
                f"Could not extract the signer certificate for the "
                f"signature in field {field_name!r}: {e}",
                field_name=field_name,
            ) from e

        eci = signed_data['encap_content_info']
        content_type = eci['content_type'].native
        if content_type == 'data':
            actual_digest = embedded.compute_digest()
        else:
            # Timestamp token: the CMS protects the TSTInfo blob, and the
            # document digest is the message imprint.
            raw_content = bytes(eci['content'])
            md = hashes.Hash(
                get_pyca_cryptography_hash(embedded.md_algorithm)
            )
            md.update(raw_content)
            actual_digest = md.finalize()
            try:
                imprint = eci['content'].parsed['message_imprint'][
                    'hashed_message'
                ].native
            except Exception as e:  # pragma: nocover
                raise SignaturePreservationError(
                    f"Could not read the timestamp imprint for the signature "
                    f"in field {field_name!r}: {e}",
                    field_name=field_name,
                ) from e
            if imprint != embedded.compute_digest():
                raise SignaturePreservationError(
                    f"The timestamp imprint does not match the document "
                    f"digest for the signature in field {field_name!r}.",
                    field_name=field_name,
                )

        try:
            intact, valid = validate_sig_integrity(
                signer_info,
                cert,
                expected_content_type=content_type,
                actual_digest=actual_digest,
            )
        except Exception as e:
            raise SignaturePreservationError(
                f"Cryptographic validation of the signature in field "
                f"{field_name!r} failed: {e}",
                field_name=field_name,
            ) from e
        if not intact:
            raise SignaturePreservationError(
                f"The document digest of the signature in field "
                f"{field_name!r} does not match its CMS contents.",
                field_name=field_name,
            )
        if not valid:
            raise SignaturePreservationError(
                f"The CMS signature in field {field_name!r} does not verify.",
                field_name=field_name,
            )

    # ------------------------------------------------------------------
    # Direct write paths
    # ------------------------------------------------------------------

    def write(self, stream):
        if not self.objects and not self._force_write_when_empty:
            # just write the original and then bail
            self._write_header(stream)
            return
        self._prep_dom_for_writing()
        if self._signature_preservation_active():
            self._guarded_write(stream)
        else:
            super().write(stream)

    def write_in_place(self):
        """
        Write the updated file contents in-place to the same stream as
        the input stream.
        This obviously requires a stream supporting both reading and writing
        operations.
        """
        self._prep_dom_for_writing()
        if self._signature_preservation_active():
            self._guarded_write_in_place()
        elif self._need_mac_on_write:
            from pyhanko.pdf_utils.crypt import pdfmac

            pdfmac.add_standalone_mac(self, in_place=True)
        else:
            stream = self.prev.stream
            stream.seek(0, os.SEEK_END)
            self._write_updated_section(stream)

    def _guarded_write(self, stream):
        start_pos = None
        try:
            if stream.seekable():
                start_pos = stream.tell()
        except (AttributeError, OSError):  # pragma: nocover
            pass

        staging = self._open_staging_stream()
        try:
            self._render_staged_document(staging)
            self._verify_staged_document(
                staging, verify_new_signatures=False
            )
            staging.seek(0)
            if start_pos is not None:
                stream.seek(start_pos)
            self._copy_staged(staging, stream)
            if hasattr(stream, 'flush'):
                stream.flush()
        finally:
            staging.close()

    def _guarded_write_in_place(self):
        staging = self._open_staging_stream()
        try:
            self._render_staged_document(staging)
            self._verify_staged_document(
                staging, verify_new_signatures=False
            )
            dest = self.prev.stream
            dest.seek(0)
            dest.truncate(0)
            self._copy_staged(staging, dest)
            if hasattr(dest, 'flush'):
                dest.flush()
        finally:
            staging.close()

    # ------------------------------------------------------------------
    # Signing support
    # ------------------------------------------------------------------

    def assert_signing_allowed(self):
        """
        Internal API: fail fast if appending an ordinary signature would
        violate a signature in the original document.

        This handles the ``NO_CHANGES`` certification case explicitly, so that
        the failure is reported as a :class:`.SignaturePreservationError`
        that identifies the offending signature. All other constraints
        (``/FieldMDP`` locks, ``FILL_FORMS`` DocMDP levels, etc.) are enforced
        when the fully signed document is verified.
        """
        from pyhanko.sign.fields import MDPPerm

        for preserved in self._preserved_signatures:
            if preserved.doc_mdp == MDPPerm.NO_CHANGES:
                raise SignaturePreservationError(
                    f"The certification signature in field "
                    f"{preserved.field_name!r} forbids all changes, so no "
                    f"further signature can be appended.",
                    field_name=preserved.field_name,
                )

    def _finalize_staged_signing_output(
        self, staging, *, in_place: bool, output
    ):
        """
        Internal API: verify the fully signed staged output, and then commit
        it to the destination.
        """

        staging.seek(0)
        try:
            staged_reader = PdfFileReader(staging, strict=False)
        except Exception as e:
            raise SignaturePreservationError(
                f"The signed document could not be read back for "
                f"verification: {e}"
            ) from e

        # All signatures in the final document must be valid, including the
        # one that was just added.
        preserved_names = {p.field_name for p in self._preserved_signatures}
        staged_names = set()
        from pyhanko.sign.fields import enumerate_sig_fields

        try:
            for fq_name, _o, _r in enumerate_sig_fields(
                staged_reader, filled_status=True
            ):
                staged_names.add(fq_name)
        except Exception as e:  # pragma: nocover
            raise SignaturePreservationError(
                f"Could not enumerate the signatures in the signed "
                f"document: {e}"
            ) from e
        if not preserved_names <= staged_names:
            missing = preserved_names - staged_names
            name = sorted(missing)[0]
            raise SignaturePreservationError(
                f"The signature in field {name!r} is no longer present in "
                f"the signed document.",
                field_name=name,
            )
        self._verify_staged_reader(
            staged_reader, verify_new_signatures=True
        )

        # Only now commit the output.
        return self._commit_signing_output(
            staging, in_place=in_place, output=output
        )

    def _commit_signing_output(self, staging, *, in_place: bool, output):
        """
        Copy the staged, verified signing output to its final destination.

        Internal API, used by :class:`~pyhanko.sign.signers.PdfSigner`.
        """

        from io import BytesIO

        if in_place:
            dest = self.prev.stream
            try:
                dest.seek(0)
                dest.truncate(0)
            except (AttributeError, OSError):  # pragma: nocover
                pass
            self._copy_staged(staging, dest)
            if hasattr(dest, 'flush'):
                dest.flush()
            return dest
        elif output is None:
            dest = BytesIO()
            self._copy_staged(staging, dest)
            return dest
        else:
            try:
                if output.seekable():
                    output.seek(0)
            except (AttributeError, OSError):  # pragma: nocover
                pass
            self._copy_staged(staging, output)
            if hasattr(output, 'flush'):
                output.flush()
            return output

    # ------------------------------------------------------------------
    # Misc
    # ------------------------------------------------------------------

    @property
    def document_meta_view(self) -> DocumentMetadata:
        return self._meta.view_over(self.prev.document_meta_view)

    def _write_updated_section(self, stream):
        """
        Only write the updated and new objects to the designated output stream.

        The new PDF file can then be put together by concatenating the original
        input with the generated output.

        .. danger::
            The offsets in this output will typically be wrong unless the missing
            previous section is somehow taken into account.

        .. danger::
            Object graph finalisation will not run.

        :param stream:
            Output stream to write to.
        """
        self._write(stream, skip_header=True)

    def ensure_output_version(self, version):
        # check header
        if self.prev.input_version >= version:
            return
        # check root
        root = self.root
        try:
            ver = root[pdf_name('/Version')]
            cur_version = parse_catalog_version(ver)
            if cur_version is not None and cur_version >= version:
                return
        except (KeyError, ValueError, TypeError):
            pass
        version_str = pdf_name('/%d.%d' % version)
        root[pdf_name('/Version')] = version_str
        self.update_root()
        self.output_version = version

    @classmethod
    def _handle_id(cls, prev):
        # There are a number of issues at play here
        #  - Documents *should* have a unique id, but it's not a strict
        #    requirement unless the document is encrypted.
        #  - We are updating an existing document, but the result is not the
        #    same document. Hence, we want to assign an ID to this document that
        #    is not the same as the one on the existing document.
        #  - The first part of the ID is part of the key derivation used to
        #    to encrypt documents. Since we need to encrypt the file using
        #    the same cryptographic data as the original, we cannot change
        #    this value if it is present (cf. § 7.6.3.3 in ISO 32000).
        #    Even when no encryption is involved, changing this part violates
        #    the spec (cf. § 14.4 in loc. cit.)

        # noinspection PyArgumentList
        id2 = generic.ByteStringObject(os.urandom(16))
        try:
            id1, _ = prev.trailer["/ID"]
            # is this a bug in PyPDF2?
            if isinstance(id1, generic.TextStringObject):
                # noinspection PyArgumentList
                id1 = generic.ByteStringObject(id1.original_bytes)
        except KeyError:
            # no primary ID present, so generate one
            # noinspection PyArgumentList
            id1 = generic.ByteStringObject(os.urandom(16))
        return generic.ArrayObject([id1, id2])

    def get_object(self, ido, as_metadata_stream: bool = False):
        try:
            return super().get_object(
                ido, as_metadata_stream=as_metadata_stream
            )
        except KeyError:
            return self.prev.get_object(
                ido, as_metadata_stream=as_metadata_stream
            )

    def mark_update(
        self, obj_ref: Union[generic.Reference, generic.IndirectObject]
    ):
        ix = (obj_ref.generation, obj_ref.idnum)
        self.objects[ix] = obj_ref.get_object()

    # TODO: this new API allows me to simplify a lot of bookkeeping
    #  in the library
    def update_container(self, obj: generic.PdfObject):
        container_ref = obj.container_ref
        if container_ref is None:
            # this means that in all likelihood, the object was added by this
            # writer, and is therefore about to be written anyway.
            return
        if isinstance(container_ref, generic.TrailerReference):
            # nothing to do, the trailer is always written
            return
        elif isinstance(container_ref, generic.Reference):
            self.mark_update(container_ref)
            return
        raise TypeError  # pragma: nocover

    def update_root(self):
        self.mark_update(self._root)

    def _write_header(self, stream):
        # copy the original data to the output
        input_pos = self.input_stream.tell()
        self.input_stream.seek(0)
        misc.chunked_write(
            bytearray(self.IO_CHUNK_SIZE), self.input_stream, stream
        )
        self.input_stream.seek(input_pos)

    def set_info(
        self,
        info: Optional[Union[generic.IndirectObject, generic.DictionaryObject]],
    ):
        info = super().set_info(info)
        if info is not None:
            # also update our trailer
            self.trailer['/Info'] = info
        else:
            del self.trailer['/Info']
        return info

    def _populate_trailer(self, trailer):
        trailer.update(self.trailer.flatten())
        super()._populate_trailer(trailer)
        trailer[pdf_name('/Prev')] = generic.NumberObject(
            self.prev.last_startxref
        )
        if self.prev.encrypted and not self.security_handler.is_authenticated():
            # removing encryption in an incremental update is impossible
            raise misc.PdfWriteError(
                'Cannot update this document without encryption credentials '
                'from the original. Please call encrypt() with the password '
                'of the original file before calling write().'
            )

    def set_custom_trailer_entry(
        self, key: generic.NameObject, value: generic.PdfObject
    ):
        """
        Set a custom, unmanaged entry in the document trailer or cross-reference
        stream dictionary.

        .. warning::
            Calling this method to set an entry that is managed by pyHanko
            internally (info dictionary, document catalog, etc.) has undefined
            results.

        :param key:
            Dictionary key to use in the trailer.
        :param value:
            Value to set
        """
        self.trailer[key] = value

    def encrypt(self, user_pwd):
        """Method to handle updates to encrypted files.

        This method handles decrypting of the original file, and makes sure
        the resulting updated file is encrypted in a compatible way.
        The standard mandates that updates to encrypted files be effected using
        the same encryption settings. In particular, incremental updates
        cannot remove file encryption.

        :param user_pwd:
            The original file's user password.

        :raises PdfReadError:
            Raised when there is a problem decrypting the file.
        """

        prev = self.prev
        result = prev.decrypt(user_pwd)

        # take care to use the same encryption algorithm as the underlying file
        self._encrypt = prev.trailer.raw_get("/Encrypt")
        return result

    def encrypt_pubkey(self, credential: EnvelopeKeyDecrypter):
        """Method to handle updates to files encrypted using public-key
        encryption.

        The same caveats as :meth:`encrypt` apply here.


        :param credential:
            The :class:`.EnvelopeKeyDecrypter` handling the recipient's
            private key.

        :raises PdfReadError:
            Raised when there is a problem decrypting the file.
        """

        prev = self.prev
        result = prev.decrypt_pubkey(credential)
        self._encrypt = prev.trailer.raw_get("/Encrypt")
        return result

Reading and writing PDF files
=============================

.. note::
    This page only describes the read/write functionality of the
    :mod:`~.pyhanko.pdf_utils` package. See :doc:`pdf-utils` for further
    information.



Reading files
-------------

Opening PDF files for reading and writing in pyHanko is easy.

For example, to instantiate a :class:`~.pyhanko.pdf_utils.reader.PdfFileReader`
reading from ``document.pdf``, it suffices to do the following.

.. code-block:: python

    from pyhanko.pdf_utils.reader import PdfFileReader

    with open('document.pdf', 'rb') as doc:
        r = PdfFileReader(doc)
        # ... do stuff ...


In-memory data can be read in a similar way: if ``buf`` is a :class:`bytes`
object containing data from a PDF file, you can use it in a
:class:`~.pyhanko.pdf_utils.reader.PdfFileReader` as follows.

.. code-block:: python

    from pyhanko.pdf_utils.reader import PdfFileReader
    from io import BytesIO

    buf = b'<PDF file data goes here>'
    doc = BytesIO(buf)
    r = PdfFileReader(doc)
    # ... do stuff ...


Modifying files
---------------

If you want to modify a PDF file, use
:class:`~.pyhanko.pdf_utils.incremental_writer.IncrementalPdfFileWriter`,
like so.

.. code-block:: python

    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter

    with open('document.pdf', 'rb+') as doc:
        w = IncrementalPdfFileWriter(doc)
        # ... do stuff ...
        w.write_in_place()

Using
:meth:`~.pyhanko.pdf_utils.incremental_writer.IncrementalPdfFileWriter.write_in_place`
will cause the generated update to be appended to the same stream as the input
stream; this is why we open the file with ``'rb+'``.
If you want the output to be written to a different file or buffer, use
:meth:`~.pyhanko.pdf_utils.incremental_writer.IncrementalPdfFileWriter.write`
instead.
Obviously, opening the input file with ``'rb'`` is sufficient in this case.

.. note::
    Due to the way PDF signing works, pyHanko's signing API will usually
    take care of calling ``write`` or ``write_in_place`` as appropriate,
    and do its own processing of the results.
    In most standard use cases, you probably don't need to worry about explicit
    writes too much.

    Any
    :class:`~.pyhanko.pdf_utils.incremental_writer.IncrementalPdfFileWriter`
    objects used in a signing operation should be discarded afterwards.
    If you want to continue appending updates to a signed document, create
    a new
    :class:`~.pyhanko.pdf_utils.incremental_writer.IncrementalPdfFileWriter`
    on top of the output.

Auditing and stripping actions
------------------------------

PDF files can contain actions triggered from a variety of "entry points":
the document's ``/OpenAction``, the additional-actions (``/AA``) dictionaries
of pages, annotations and AcroForm fields, the ``/A`` action of annotations,
and JavaScript embedded via the ``/Names`` → ``/JavaScript`` name tree.
Before sharing a document, you may want to remove scripts and external
jumps while preserving internal page-navigation links.

:meth:`~pyhanko.pdf_utils.reader.PdfFileReader.audit_actions` walks all of
these entry points and returns a dictionary keyed by catalog-relative paths
(tuples of dictionary names and zero-based array indices; crossing an
indirect reference does not add a segment). Each value is either
``"keep"`` or ``"drop"``.

An entry is only classified as ``"keep"`` if its entire action graph consists
of internal page jumps: every action must be a ``/GoTo`` with a destination
array whose first element is an indirect reference to a page in this file's
page tree, whose second element is a name, and whose remaining elements are
numbers or ``null``; any ``/Next`` branches must be equally well-behaved and
the whole graph must be acyclic. Everything else — including JavaScript,
external actions and unreadable actions — is classified as ``"drop"``.

.. code-block:: python

    from pyhanko.pdf_utils.reader import PdfFileReader

    with open('document.pdf', 'rb') as doc:
        r = PdfFileReader(doc)
        for path, verdict in r.audit_actions().items():
            print(path, verdict)

To produce a sanitised copy, pass ``local_actions_only=True`` to
:func:`~pyhanko.pdf_utils.writer.copy_into_new_writer`. Only the entry points
classified as ``"keep"`` are retained; the ordering and sharing relations of
their action chains, the page order, page content and form field values are
all preserved, and retained destinations are rewritten to point at the
corresponding pages in the output. The result is saved in the usual way, by
calling :meth:`~.BasePdfFileWriter.write` on the returned writer.

.. code-block:: python

    from io import BytesIO

    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.pdf_utils.writer import copy_into_new_writer

    with open('document.pdf', 'rb') as doc:
        r = PdfFileReader(doc)
        writer = copy_into_new_writer(r, local_actions_only=True)
        out = BytesIO()
        writer.write(out)

Re-opening ``out`` and running
:meth:`~.pyhanko.pdf_utils.reader.PdfFileReader.audit_actions` again yields
exactly the entry points that were originally marked ``"keep"``, still with
verdict ``"keep"``. With the switch left at its default of ``False``, the
input is copied exactly as before, without any filtering.

.. note::
    A malformed page tree or field tree, an unreadable event dictionary, or
    an encrypted input cause :meth:`~.pyhanko.pdf_utils.reader.PdfFileReader.audit_actions`
    to raise :class:`~pyhanko.pdf_utils.misc.PdfReadError`. An *action* that
    cannot be read is not fatal: its entry point is simply reported as
    ``"drop"``.

Protecting existing signatures
------------------------------

If the input document already contains signatures, an incremental update might
inadvertently invalidate them.
To have pyHanko check this before it writes anything, construct the writer
with ``preserve_signatures=True``:

.. code-block:: python

    from pyhanko.pdf_utils.incremental_writer import (
        IncrementalPdfFileWriter,
        SignaturePreservationError,
    )

    with open('signed.pdf', 'rb+') as doc:
        w = IncrementalPdfFileWriter(doc, preserve_signatures=True)
        # ... do stuff ...
        try:
            w.write_in_place()
        except SignaturePreservationError as e:
            print(f"Would invalidate signature in field {e.field_name}")

The same flag applies when signing with
:class:`~pyhanko.sign.signers.PdfSigner`, i.e. to
:meth:`~pyhanko.sign.signers.PdfSigner.sign_pdf`,
:meth:`~pyhanko.sign.signers.PdfSigner.async_sign_pdf` and the lower-level
``digest_doc_for_signing`` API, including when ``in_place=True``.
In all cases, every signature that is present in the input document must
still be discoverable under its original field name with an unchanged
``/ByteRange`` and ``/Contents`` after the update, its digest and CMS
signature must still verify, and the appended revision must respect the
``/DocMDP`` and ``/FieldMDP`` policies attached to the existing signatures.
No reliance is placed on certificate chain trust or certificate validity.

.. code-block:: python

    from pyhanko.sign import signers

    with open('signed.pdf', 'rb+') as doc:
        w = IncrementalPdfFileWriter(doc, preserve_signatures=True)
        signers.sign_pdf(
            w, signers.PdfSignatureMetadata(field_name='Approval2'),
            signer=signer, in_place=True,
        )

If those checks fail, a
:class:`~.pyhanko.pdf_utils.incremental_writer.SignaturePreservationError`
is raised, and neither the input stream nor any explicit output stream is
modified.

This should suffice to get you started with pyHanko's signing and validation
functionality, but the reader/writer classes can do a lot more.
To learn more about the inner workings of the low-level PDF
manipulation layer of the library, take a look at :doc:`pdf-utils` or
:ref:`the API reference <api-reference>`.

.. warning::
    While the :mod:`.pyhanko.pdf_utils` module is very powerful in that
    it allows you to modify objects in the PDF file in essentially arbitrary
    ways, and with a lot of control over the output, actually using it in this
    way requires some degree of familiarity with the PDF standard.

    As things are now, pyHanko does *not* offer any facilities to help you
    format documents neatly, or to do any kind of layout work beyond the most
    basic operations.
    This may or may not change in the future. In the meantime, you're probably
    better off using typesetting software or a HTML to PDF converter for your
    more complex layout needs, and let pyHanko handle the signing step at
    the end.


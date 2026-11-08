"""Correct only the observer's expected original pytest class prefix."""
import read_d4_gpg_paperless_pytest as original

assert "record['classname']=='documents.tests.test_api_documents.TestDocumentApi'" in original.SCRIPT
original.SCRIPT=original.SCRIPT.replace(
    "record['classname']=='documents.tests.test_api_documents.TestDocumentApi'",
    "record['classname']=='src.documents.tests.test_api_documents.TestDocumentApi'")

if __name__=='__main__':raise SystemExit(original.main())

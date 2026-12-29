# Edge-case inputs

This folder is named in the target structure of the project. It holds no input files, on purpose:

- Stored edge cases are in `../parsers/`: a file with a syntax error next to a good one
  (`tf_broken/`, `k8s/broken.yaml`), an unrendered Helm chart (`k8s/chart/`), YAML anchors, a
  `kind: List`, and a JSON file that is not a manifest.
- Inputs that should not sit in a repository are written by the tests into a temporary folder:
  binary data under a `.tf` name, byte-order marks, UTF-16 and Latin-1 text, CRLF line endings
  (`.gitattributes` would rewrite them), truncated and garbage files, alias bombs, deeply nested
  and oversized files, symbolic links and directory junctions. See the table `MALFORMED` and the
  tests around it in `tests/test_security.py`, `tests/test_discovery.py`, and the `tmp_path` tests
  in `tests/test_parsers_terraform.py` and `tests/test_parsers_kubernetes.py`.

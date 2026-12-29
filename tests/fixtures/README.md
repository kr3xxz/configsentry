# Test fixtures

Everything under this folder is test input for ConfigSentry. The Terraform and Kubernetes files
are deliberately misconfigured, and the secret-detection fixtures contain strings that are shaped
like credentials (`AKIAFIXTURE...`, `ghp_FIXTURE...`, PEM headers around the word FIXTURE). None of
them is, or ever was, a real credential, account or key.

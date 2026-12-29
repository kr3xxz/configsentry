# Terraform plan fixtures

`shop/plan.json` was written with the helper `tests/planfile.py`, in the format that Terraform
documents for `terraform show -json <plan file>`. It is not the output of Terraform: ConfigSentry's
tests never run it. Real output is one long line; the file here is indented so that it can be read.

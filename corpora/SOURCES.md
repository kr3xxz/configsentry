# Test corpora (Phase 7)

Public repositories cloned for validation only. They are not part of ConfigSentry, are not
redistributed with it (the `corpora/` folder is ignored, only this file is kept) and nothing in them
is executed: ConfigSentry and Checkov read their files as data.

Cloned on 2026-12-02 with `git clone --depth 1 --no-recurse-submodules --single-branch <URL>`, over
HTTPS, without an account.

| Folder | URL | Commit | Commit date | Licence (read from the `LICENSE` file in the clone) | Role |
|--------|-----|--------|-------------|------------------------------------------------------|------|
| `terragoat` | <https://github.com/bridgecrewio/terragoat> | `729f8da62c6a85ce4af5ad3d123de97776d954c4` | 2023-04-27 | Apache License 2.0 | vulnerable by design (Terraform; AWS, Azure, GCP and others) |
| `kubernetes-goat` | <https://github.com/madhuakula/kubernetes-goat> | `723a0db478f050d173d23b4ce5044b65bce0bdd0` | 2026-04-17 | MIT License, Copyright (c) 2020 Madhu Akula | vulnerable by design (Kubernetes) |
| `terraform-aws-vpc` | <https://github.com/terraform-aws-modules/terraform-aws-vpc> | `de96717ffa9ef9315ea14687055c0d53f85db5c6` | 2026-11-25 | Apache License 2.0 | maintained example code (false-positive check) |
| `terraform-aws-s3-bucket` | <https://github.com/terraform-aws-modules/terraform-aws-s3-bucket> | `65413ddedcd584e8e7601bc72792a827ec773c23` | 2026-11-17 | Apache License 2.0 | maintained example code (false-positive check) |
| `terraform-aws-rds` | <https://github.com/terraform-aws-modules/terraform-aws-rds> | `175da043429cbbe41c512f976105719f6d0e538c` | 2026-09-18 | Apache License 2.0 | maintained example code (false-positive check) |
| `microservices-demo` | <https://github.com/GoogleCloudPlatform/microservices-demo> | `c7cb6d5bfd6ea3aed768634ebbcb98cb7a523712` | 2026-10-27 | Apache License 2.0 | maintained example code with hardened Kubernetes manifests (false-positive check) |

Licence check: both licences permit copying and use, which covers cloning and reading the files for
testing. No corpus was skipped.

To reproduce the exact state: `git clone <URL> <folder>` and `git -C <folder> checkout <commit>`.

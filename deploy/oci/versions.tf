terraform {
  required_version = ">= 1.8, < 2.0"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = "7.25.0"
    }
  }
}

# Uses the authorized operator's existing OCI CLI configuration.
# Do not commit API keys, tenancy credentials, or Terraform state.
provider "oci" {
  config_file_profile = var.oci_profile
  region              = var.region
}

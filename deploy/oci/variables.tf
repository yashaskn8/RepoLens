variable "oci_profile" {
  type    = string
  default = "DEFAULT"
}
variable "region" {
  type = string
}
variable "compartment_ocid" {
  type = string
}
variable "availability_domain" {
  type = string
}
variable "arm_linux_image_ocid" {
  description = "Operator-verified Always Free eligible ARM64 Linux image in this region."
  type        = string
}
variable "ssh_public_key" {
  description = "Public key only; never a private key."
  type        = string
  validation {
    condition     = can(regex("^ssh-(ed25519|rsa) ", var.ssh_public_key))
    error_message = "Provide an SSH public key."
  }
}
variable "admin_cidr" {
  description = "Exact administrator IPv4 /32; no public Kubernetes API."
  type        = string
  validation {
    condition     = can(cidrnetmask(var.admin_cidr)) && can(regex("/32$", var.admin_cidr))
    error_message = "Use an administrator IPv4 /32 CIDR."
  }
}
variable "acknowledge_cost_review" {
  description = "Confirm account eligibility, capacity, existing free-tier consumption and the reviewed OCI plan; this does not guarantee free service."
  type        = bool
  default     = false
}

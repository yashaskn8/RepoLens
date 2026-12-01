resource "oci_core_vcn" "stage" {
  compartment_id = var.compartment_ocid
  display_name   = "repolens-private-k3s"
  cidr_blocks    = ["10.24.0.0/16"]
  dns_label      = "repolens"
}
resource "oci_core_internet_gateway" "stage" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.stage.id
  display_name   = "repolens-stage"
  enabled        = true
}
resource "oci_core_route_table" "stage" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.stage.id
  route_rules {
    destination       = "0.0.0.0/0"
    destination_type  = "CIDR_BLOCK"
    network_entity_id = oci_core_internet_gateway.stage.id
  }
}
resource "oci_core_security_list" "stage" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.stage.id
  display_name   = "repolens-private-admin"
  ingress_security_rules {
    protocol = "6"
    source   = var.admin_cidr
    tcp_options {
      min = 22
      max = 22
    }
  }
  egress_security_rules {
    protocol    = "all"
    destination = "0.0.0.0/0"
  }
}
resource "oci_core_subnet" "stage" {
  compartment_id             = var.compartment_ocid
  vcn_id                     = oci_core_vcn.stage.id
  cidr_block                 = "10.24.1.0/24"
  display_name               = "repolens-stage"
  dns_label                  = "stage"
  prohibit_public_ip_on_vnic = false
  route_table_id             = oci_core_route_table.stage.id
  security_list_ids          = [oci_core_security_list.stage.id]
}
resource "oci_core_instance" "stage" {
  compartment_id      = var.compartment_ocid
  availability_domain = var.availability_domain
  display_name        = "repolens-private-k3s"
  shape               = "VM.Standard.A1.Flex"
  shape_config {
    ocpus         = 2
    memory_in_gbs = 12
  }
  create_vnic_details {
    subnet_id        = oci_core_subnet.stage.id
    assign_public_ip = true
    display_name     = "repolens-stage"
  }
  source_details {
    source_type             = "image"
    source_id               = var.arm_linux_image_ocid
    boot_volume_size_in_gbs = 50
    boot_volume_vpus_per_gb = 10
  }
  metadata = {
    ssh_authorized_keys = var.ssh_public_key
  }
  lifecycle {
    precondition {
      condition     = var.acknowledge_cost_review
      error_message = "Review account eligibility and cost before approving provisioning."
    }
  }
}
output "admin_ssh_host" {
  value       = oci_core_instance.stage.public_ip
  description = "Administrator SSH only; no application or Kubernetes API ingress is opened."
}

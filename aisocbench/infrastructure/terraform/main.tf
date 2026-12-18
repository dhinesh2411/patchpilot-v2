terraform {
  required_version = ">= 1.6, < 2.0"
  required_providers {
    google = { source = "hashicorp/google", version = "~> 7.0" }
  }
}
variable "project" { type = string }
variable "region" { type = string }
variable "zone" { type = string }
variable "subnetwork" { type = string }
variable "environment" {
  type = string
  validation {
    condition     = contains(["staging", "production"], var.environment)
    error_message = "Provide an isolated staging or production environment."
  }
}
variable "secret_names" { type = set(string) }
provider "google" {
  project = var.project
  region  = var.region
  zone    = var.zone
}
resource "google_service_account" "origin" {
  account_id = "soc-${var.environment}-origin"
}
resource "google_secret_manager_secret_iam_member" "runtime" {
  for_each  = var.secret_names
  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.origin.email}"
}
resource "google_compute_disk" "state" {
  name = "soc-${var.environment}-state"
  zone = var.zone
  type = "pd-balanced"
  size = 50
  lifecycle { prevent_destroy = true }
}
resource "google_compute_resource_policy" "backups" {
  name   = "soc-${var.environment}-daily"
  region = var.region
  snapshot_schedule_policy {
    schedule {
      daily_schedule {
        days_in_cycle = 1
        start_time    = "01:00"
      }
    }
    retention_policy {
      max_retention_days    = 14
      on_source_disk_delete = "KEEP_AUTO_SNAPSHOTS"
    }
  }
}
resource "google_compute_disk_resource_policy_attachment" "state" {
  name = google_compute_resource_policy.backups.name
  disk = google_compute_disk.state.name
  zone = var.zone
}
resource "google_compute_instance" "origin" {
  name                = "soc-${var.environment}-origin"
  machine_type        = "e2-standard-2"
  zone                = var.zone
  deletion_protection = true
  boot_disk {
    initialize_params { image = "debian-cloud/debian-12" }
  }
  attached_disk {
    source      = google_compute_disk.state.self_link
    device_name = "soc-state"
  }
  network_interface { subnetwork = var.subnetwork }
  metadata = { enable-oslogin = "TRUE", block-project-ssh-keys = "TRUE" }
  service_account {
    email  = google_service_account.origin.email
    scopes = ["cloud-platform"]
  }
  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }
}


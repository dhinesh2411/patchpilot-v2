variable "cloud_run_console" {
  description = "Optional stateless console behind the pilot HTTPS load balancer. The API stays on the persistent origin."
  type = object({
    image                = string
    private_api_hostname = string
    network              = string
  })
  default = null
  validation {
    condition = var.cloud_run_console == null ? true : (
      can(regex("^[a-z0-9-]+-docker[.]pkg[.]dev/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$", var.cloud_run_console.image)) &&
      can(regex("^[a-z0-9-]+([.][a-z0-9-]+)+$", var.cloud_run_console.private_api_hostname))
    )
    error_message = "Supply a digest-pinned Artifact Registry image and private TLS hostname."
  }
}

resource "google_service_account" "console" {
  count      = var.cloud_run_console == null ? 0 : 1
  account_id = "soc-${var.environment}-console"
}

resource "google_cloud_run_v2_service" "console" {
  count               = var.cloud_run_console == null ? 0 : 1
  name                = "soc-${var.environment}-console"
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  deletion_protection = true
  template {
    service_account = google_service_account.console[0].email
    scaling {
      min_instance_count = 0
      max_instance_count = 3
    }
    vpc_access {
      egress = "PRIVATE_RANGES_ONLY"
      network_interfaces {
        network    = var.cloud_run_console.network
        subnetwork = var.subnetwork
        tags       = ["soc-${var.environment}-console"]
      }
    }
    containers {
      image = var.cloud_run_console.image
      ports { container_port = 8080 }
      env {
        name  = "API_UPSTREAM"
        value = "https://${var.cloud_run_console.private_api_hostname}"
      }
      startup_probe {
        http_get {
          path = "/healthz"
          port = 8080
        }
      }
    }
  }
}

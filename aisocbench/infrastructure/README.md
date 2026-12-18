# GCP pilot topology

The optional console.tf module runs the stateless React/Caddy console on Cloud Run. The investigation API, Node worker, and delivery service share one SQLite WAL database on a durable disk attached to the private Compute Engine origin. The console has a separate service account. Secret access granted to the origin does not extend to the console.

Before enabling cloud_run_console, mirror the scanned console image to Artifact Registry and verify its digest. Supply that image, the VPC network and a private DNS hostname for the origin. Configure an HTTPS listener on the origin that forwards to the loopback console port, with a certificate trusted by the Cloud Run container. Resolve the hostname to a private address. Permit TCP 443 from the console revision network tag. Configure a regional serverless NEG, HTTPS load balancer, certificate, the appropriate invoker identity and soc.example.com DNS in the authorized project. The template restricts ingress to internal and load-balancer traffic. Keep the canonical origin on the stateful API set to https://soc.example.com.

For staging acceptance, check the external health endpoint, sign in through the target hostname, verify the secure session cookie, stream a case update, and confirm PDF export. Cycle a console revision and a worker separately. Check that the authenticated session, investigation evidence and case disposition survive. Restore a separate origin from an off-host backup before production cutover. This topology has passed provider schema validation only.

Google documents the VPC routing and subnet requirements for this configuration. [Cloud Run Direct VPC egress](https://docs.cloud.google.com/run/docs/configuring/vpc-direct-vpc)

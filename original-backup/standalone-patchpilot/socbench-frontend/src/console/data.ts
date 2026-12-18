export type SeverityCode = "C" | "H" | "M" | "L";

export type SupportedEndpointId =
  "beh" | "chaos-game" | "upg" | "chaos-game-gitlab";

export interface SupportedEndpoint {
  id: SupportedEndpointId;
  name: string;
  shortName: string;
  description: string;
  environment: "production" | "staging" | "development" | "test";
  criticality: "critical" | "high" | "medium" | "low";
  cloudProvider: "aws" | "azure" | "gcp" | "on-prem" | "multi";
  defaultConnector: string;
}

/**
 * Exact 4 supported endpoint scopes in the live SOC workspace.
 * Live counts and scope metadata come from GET /api/applications.
 */
export const SUPPORTED_ENDPOINTS: readonly SupportedEndpoint[] = [
  {
    id: "beh",
    name: "BEH from CrowdStrike",
    shortName: "BEH",
    description:
      "BEH endpoint and detection telemetry ingested from CrowdStrike Falcon.",
    environment: "production",
    criticality: "critical",
    cloudProvider: "aws",
    defaultConnector: "CrowdStrike Falcon",
  },
  {
    id: "chaos-game",
    name: "Chaos Game",
    shortName: "Chaos Game",
    description:
      "Chaos Game application servers, workloads, and runtime telemetry.",
    environment: "production",
    criticality: "high",
    cloudProvider: "aws",
    defaultConnector: "Application Telemetry",
  },
  {
    id: "upg",
    name: "UPG",
    shortName: "UPG",
    description:
      "UPG core service endpoints, APIs, and gateway security events.",
    environment: "production",
    criticality: "critical",
    cloudProvider: "aws",
    defaultConnector: "Service Logs",
  },
  {
    id: "chaos-game-gitlab",
    name: "GitLab Server for Chaos Game",
    shortName: "Chaos GitLab",
    description:
      "Dedicated GitLab SCM server and CI/CD runner infrastructure for Chaos Game.",
    environment: "production",
    criticality: "high",
    cloudProvider: "on-prem",
    defaultConnector: "GitLab Audit & Runner Logs",
  },
] as const;

export const SUPPORTED_ENDPOINT_IDS: readonly SupportedEndpointId[] =
  SUPPORTED_ENDPOINTS.map((e) => e.id);

export function getSupportedEndpoint(
  applicationId: string,
): SupportedEndpoint | undefined {
  return SUPPORTED_ENDPOINTS.find((e) => e.id === applicationId);
}

export function getEndpointLabel(applicationId: string): string {
  return getSupportedEndpoint(applicationId)?.name ?? applicationId;
}

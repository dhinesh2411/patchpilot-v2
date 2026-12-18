# Jira Cloud synchronization

The notifications profile can reconcile existing tickets selected by an operator. The pilot keeps external ticket closure disabled. Each private binding authorizes one tenant, one existing case, one Jira Cloud site and one issue. The adapter cannot create tickets. Configure a narrowly scoped Jira identity and mount its token as a private file readable by the notifier.

For a Jira-only notifier set SOC_NOTIFICATION_ROUTES_FILE to an empty value. Existing notification deployments can retain the /run/notifications/routes.json default. Set SOC_JIRA_BINDINGS_FILE to a JSON file containing an array of bindings. Each binding has tenant, caseId, origin, project, issue, email, tokenFile and targets. A targets entry named "open" or "closed" supplies the exact destination status ID, the exact workflow transition ID and a list called "from" of permitted starting status IDs. Omit "closed" to disable external closure. The notifier loads the file on startup. Restart the notifier after a binding change; stop it immediately to pause all outbound requests. Binding a ticket in one tenant prevents it from being linked to another.

Example of the target field for an already authorized **open** transition only:

    {"open":{"status":"1","transition":"11","from":["2"]}}

The adapter reads Jira's issue key, project and current status before every transition. It verifies the transition's destination against the live workflow and reads the status again after provider acceptance. An external close additionally requires a matching local closure event, a final report with references to the triggering sensor evidence and separate verification evidence, and a deterministic eligible verdict. Provider failures retain a bounded retry lease. Recovery after an ambiguous transition reads Jira first. The case timeline gains a verified event only after readback. Triage and closure in the SOC remain independent of provider availability.

The controlled acceptance suite covers no double transition after a lost response, out-of-scope or missing evidence, wrong issue or workflow, bounded retries, and disabled synchronization. Live acceptance requires an authorized Jira Cloud test issue and operator-provided transition mappings. [Jira Cloud issue API](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/)

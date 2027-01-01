# Products

When a rule names a product in the table below, with the service the table gives, `secops_udm` does two things by
itself:

- **It searches only that product's logs.** The query starts with a condition on the product's SecOps log type
  ([#114](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/114)). A [Zeek](#zeek) rule also searches
  only the kind of log that its `service` names.
- **It maps the fields of that product's log** to where Google's parser for the product stores them
  ([#127](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/127)).

## Which products

| Product | Log source | Log type |
| --- | --- | --- |
| [GitHub](#github) | `product: github` | `GITHUB` |
| [OneLogin](#onelogin) | `product: onelogin`, `service: onelogin.events` | `ONELOGIN_SSO` |
| [Duo](#duo) | `product: cisco`, `service: duo` | `DUO_AUTH` |
| [FortiGate](#fortigate) | `product: fortigate`, `service: event` | `FORTINET_FIREWALL` |
| [Okta](#okta) | `product: okta`, `service: okta` | `OKTA` |
| [Entra ID audit logs](#entra-id-audit-logs) | `product: azure`, `service: auditlogs` | `AZURE_AD_AUDIT` |
| [Entra ID sign-in logs](#entra-id-sign-in-logs) | `product: azure`, `service: signinlogs` | `AZURE_AD`, `AZURE_AD_SIGNIN` |
| [Zeek](#zeek) | `product: zeek`, `service: conn`, `dce_rpc`, `dns`, `http`, `kerberos`, `rdp`, `smb_files` or `x509` | `BRO_JSON` |

The rule's `product` and `service` must be written exactly as in the table. GitHub rules can have any service or none.
Other services of the other products, such as Cisco's `aaa` or Azure's `activitylogs`, get nothing from this page.
Rules for an operating system, such as `product: windows`, and rules with only a category or a service get no log type
condition, because they don't say which product recorded the events. To limit those, see
[Add a condition to every query](custom-pipelines.md#add-a-condition-to-every-query).

## The log type condition

A GitHub rule with `action: org.disable_two_factor_requirement` gives this UDM search:

```text
metadata.log_type = "GITHUB" AND metadata.product_event_type = "org.disable_two_factor_requirement" nocase
```

In a YARA-L rule the condition is a line of its own in `events:`:

```text
    $event1.metadata.log_type = "GITHUB"
    $event1.metadata.product_event_type = "org.disable_two_factor_requirement" nocase
```

- A product with two log types searches both, joined with `OR`.
- A [Zeek](#zeek) rule also gets a condition on the kind of log, after the log type.
- The [event type filter](event-types.md), when the rule has one, comes after these.
- A rule's own `event_types` key changes only the event types. The other conditions and the product's field mappings
  stay.
- In a [correlation rule](correlation-rules.md), each base rule keeps its own log type and kind of Zeek log, so
  rules for different products, or for different Zeek logs, can be used together.
- **If your logs have another log type**, for example because you use a parser of your own, set
  [`prepend_metadata=false`](usage.md#backend-options). That leaves out the log type condition, and also the conditions
  on the kind of Zeek log and on an [EDR product's name for the event](edr-pipelines.md) and the event type filter, for
  every rule you convert. The field mappings stay. You can add your own log type with
  [a pipeline of your own](custom-pipelines.md#add-a-condition-to-every-query).

## GitHub

The mappings follow Google's
[GitHub parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/github), as last updated on
2026-12-21:

| Sigma field | UDM field |
| --- | --- |
| `action` | `metadata.product_event_type` |
| `actor` | `principal.user.userid` |
| `actor_ip` | `principal.ip` |
| `actor_location.country_code` | `principal.location.country_or_region` |
| `user` | `target.user.userid` |
| `org` | `target.administrative_domain` |
| `repo` | `target.resource.name` |
| `user_agent` | `network.http.user_agent` |
| `oauth_application` | `principal.application` |
| `hashed_token` | `network.session_id` |

- **`action` is mapped for JSON logs**, which is what
  [GitHub's audit log streaming](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise)
  sends. For syslog, the page puts it in `security_result.summary`, so these rules don't find those events.
- **`user` is the field of GitHub's log**, not the [grouped field](grouped-fields.md) `user`.
- **There is no event type filter**, unless the rule sets its own `event_types`, because the page gives different event
  types for different actions.
- **Other fields are an error**, such as `business`. The page stores many of them in `additional.fields` or in labels
  without saying under which key. Find the key in one of your events and
  [map the field](custom-pipelines.md#map-a-field) yourself, or write the UDM field in the rule.

## OneLogin

The mapping follows Google's
[OneLogin parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/onelogin-sso), as last
updated on 2026-12-21, and hasn't been checked on real events:

| Sigma field | UDM field |
| --- | --- |
| `event_type_id` | `metadata.product_event_type` |

- **The ID is compared as text**, because the page says the parser stores it as a string.
- **There is no event type filter**, unless the rule sets its own `event_types`.
- **Other fields are an error.** Write the UDM field in the rule, or
  [map the field](custom-pipelines.md#map-a-field) yourself.

## Duo

The mappings follow Google's
[Duo authentication log parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/duo-auth),
as last updated on 2026-12-21, and haven't been checked on real events:

| Sigma field | UDM field |
| --- | --- |
| `event_type` | `metadata.product_event_type` |
| `reason` | `security_result.summary` |

- **These are Duo's authentication logs only.** Duo's administrator logs and other logs have other log types, and these
  rules don't search them.
- **There is no event type filter**, unless the rule sets its own `event_types`.
- **Other fields are an error.** Write the UDM field in the rule, or
  [map the field](custom-pipelines.md#map-a-field) yourself.

## FortiGate

The mappings follow Google's
[Fortinet firewall parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/fortinet-firewall),
as last updated on 2026-12-21, and haven't been checked on real events:

| Sigma field | UDM field |
| --- | --- |
| `action` | `security_result.action_details` |
| `cfgpath` | `additional.fields["cfgpath"]` |

- **The log type covers all of a FortiGate's logs** (traffic, UTM and event), so the query doesn't check
  `service: event`. A rule's other conditions, such as `cfgpath`, do that.
- **There is no event type filter**, unless the rule sets its own `event_types`.
- **Other fields are an error.** Write the UDM field in the rule, or
  [map the field](custom-pipelines.md#map-a-field) yourself.

## Okta

The mappings follow Google's
[Okta parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/okta), as last updated on
2026-12-29, and its
[change log](https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/okta-changelog). The mappings of
`outcome.result`, `legacyEventType` and `debugContext.debugData.behaviors` are checked on real events, because the page
gives another field, no key or no row of their own for them:

| Sigma field | UDM field |
| --- | --- |
| `eventType` | `metadata.product_event_type` |
| `displayMessage` | `security_result.summary` |
| `outcome.result` | `security_result.action_details` |
| `outcome.reason` | `security_result.category_details` |
| `legacyEventType` | `security_result.detection_fields["legacyEventType"]` |
| `actor.alternateId` | `principal.user.email_addresses` |
| `debugContext.debugData.behaviors` | `security_result.description` |
| `debugContext.debugData.requestUri` | `target.url` |
| `securityContext.isProxy` | `network.is_proxy` |

- **`actor.alternateId` finds only e-mail addresses.** The parser stores other names in `principal.user.userid`. So
  SigmaHQ's `okta_password_in_alternateid_field` rule doesn't exclude IDs that start with `0oa`, and can give extra
  results.
- **There is no event type filter**, unless the rule sets its own `event_types`.
- **Other fields are an error.** For the other fields SigmaHQ's Okta rules use, the error says why.

## Entra ID audit logs

The mappings follow Google's
[Azure AD audit parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/azure-ad-audit),
as last updated on 2026-12-29, and its
[change log](https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/azure-ad-audit-changelog). The mappings
of `Category`, `category` and `LoggedByService` are checked on real events:

| Sigma field | UDM field |
| --- | --- |
| `properties.message` | `metadata.product_event_type` |
| `operationName` | `metadata.product_event_type` |
| `OperationName` | `metadata.product_event_type` |
| `ActivityDisplayName` | `metadata.product_event_type` |
| `Category` | `security_result.category_details` |
| `category` | `security_result.category_details` |
| `LoggedByService` | `additional.fields["loggedByService"]` |
| `Status` | `security_result.summary` |
| `properties.result` | `security_result.summary` |

- **`properties.message` is searched as the activity's name**, which most of SigmaHQ's rules write in it, such as
  `Add member to role`. Google's page puts `record_properties_message`, its name for the log's
  `record.properties.message`, in `metadata.description`.
- **`ActivityDisplayName` is searched in `metadata.product_event_type`**, where Google's page puts
  `activityDisplayName`. It puts `ActivityDisplayName`, with a capital A, in `metadata.description`.
- **For logs that write the result as `Result`**, with a capital letter, Google's page puts it in
  `security_result.description`, which a `Status` condition doesn't search.
- **Check the activity's name in your rule.** A name that Entra doesn't write gives a search that finds nothing. See
  [Limitations](limitations.md).
- **There is no event type filter**, unless the rule sets its own `event_types`.
- **Other fields are an error**, such as the changed properties of a target (`TargetResources`). For many of them, the
  error says why.

## Entra ID sign-in logs

Google has two parsers for these logs, so the query searches both log types. Only fields that both store alike are
mapped, following the [Azure AD](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/azure-ad) page
(as last updated on 2026-12-29) and the
[Azure AD sign-in](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/azure-ad-signin) page (as last
updated on 2026-12-21). These mappings haven't been checked on real events:

| Sigma field | UDM field |
| --- | --- |
| `userAgent` | `network.http.user_agent` |
| `ClientApp` | `principal.application` |

- **There is no event type filter**, unless the rule sets its own `event_types`.
- **Other fields are an error**, such as `ResultType` and `Status`, which the two parsers store in different fields.
  For many of them, the error says why.
- **A sign-in rule converts when it tests only the fields in the table.** Most of SigmaHQ's sign-in log rules test
  others.

## Entra ID risk detections and PIM

Rules with `service: riskdetection` or `service: pim` get no log type and no field mappings. For `riskEventType`, the
field SigmaHQ's rules use, the error says why.

## Zeek

Zeek writes several kinds of log, such as `dns.log`, and the rule's `service` says which one it is about. A rule with
`service: dce_rpc` and `operation: JobAdd` gives this UDM search:

```text
metadata.log_type = "BRO_JSON" AND metadata.product_event_type = "dce_rpc" AND additional.fields["operation"] = "JobAdd" nocase
```

Google's page doesn't say that `metadata.product_event_type` holds the kind of log. This is checked on real events, but
not for `rdp`.

The mappings follow Google's
[Zeek parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/bro-json), as last updated on
2026-12-21. For the fields below that are in `additional.fields`, the page says only `additional.fields.key/value`,
without the key. The keys in the table are Zeek's names of the fields, checked on real events:

| Service | Sigma field | UDM field |
| --- | --- | --- |
| all but `x509` | `id.orig_h` | `principal.ip` |
| all but `x509` | `id.orig_p` | `principal.port` |
| all but `x509` | `id.resp_h` | `target.ip` |
| all but `x509` | `id.resp_p` | `target.port` |
| `conn` | `orig_bytes` | `network.sent_bytes` |
| `conn` | `resp_bytes` | `network.received_bytes` |
| `dce_rpc` | `endpoint` | `additional.fields["endpoint"]` |
| `dce_rpc` | `operation` | `additional.fields["operation"]` |
| `dns` | `query` | `network.dns.questions.name` |
| `dns` | `answers` | `network.dns.answers.data` |
| `dns` | `qtype_name` | `additional.fields["qtype_name"]` |
| `dns` | `rejected` | `additional.fields["rejected"]` |
| `http` | `method` | `network.http.method` |
| `http` | `host` | `target.hostname` |
| `http` | `uri` | `target.url` |
| `http` | `user_agent` | `network.http.user_agent` |
| `http` | `status_code` | `network.http.response_code` |
| `http` | `resp_mime_types` | `additional.fields["resp_mime_types"]` |
| `http` | `c-uri` | `target.url` |
| `http` | `c-useragent` | `network.http.user_agent` |
| `kerberos` | `request_type` | `additional.fields["request_type"]` |
| `kerberos` | `service` | `additional.fields["service"]` |
| `kerberos` | `cipher` | `network.tls.cipher` |
| `smb_files` | `path` | `target.file.full_path` |
| `smb_files` | `name` | `additional.fields["name"]` |
| `x509` | `certificate.serial` | `network.tls.server.certificate.serial` |

- **Only Zeek logs with the log type `BRO_JSON` are searched.** Google has three default parsers for Zeek logs, for the
  log types `BRO_JSON`, `BRO_TSV` and `CORELIGHT`. For about half of the fields in the table, Google's pages for the
  other two give another UDM field or none.
- **`uri` is searched in `target.url`**, which holds the host and the URI together, such as `example.com/a.exe`. An
  exact value or one with `|startswith` that starts with `/` is looked for after the host, as `c-uri` is in a
  [proxy rule](web-and-dns-rules.md#conditions-on-the-url). Any other text is looked for in the whole URL, so
  `uri|contains: webdav` also finds a host name with `webdav` in it.
- **`uri` stands for the host and the URI together** as a field to group by or to count in a correlation rule, in a
  comparison with another field (`|fieldref`) and in a [list lookup](data-tables.md#which-lookup-to-write).
- **A rule with a `uri` or `c-uri` value that is looked for after the host can't be saved** with `to_dict()` after it
  was converted: pySigma then gives an error.
- **Some `smb_files` events have no `target.file.full_path`** (checked on real events; the cause isn't known). A rule
  that looks for text in `path`, such as SigmaHQ's `zeek_smb_converted_win_susp_psexec`, doesn't find them.
- **The packet counts of `conn` aren't mapped.** Google's page puts `orig_pkts` and `resp_pkts` in `additional.fields`
  and doesn't say under which key.
- **`rejected` is stored as text.** `rejected: true` and `rejected: 'true'` give the same query.
- **`resp_mime_types` can be a list in Zeek's log.** How a list with several types is stored hasn't been checked, so an
  exact value may not find such an event.
- **There is no event type filter**, unless the rule sets its own `event_types`, because one kind of log can have events
  of more than one type. This is checked on real events, although Google's parser page names one type for each kind.
  The parser's [change log](https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/bro-json-changelog)
  (2026-10-13) also describes DNS and HTTP events that failed the parser's checks and became `GENERIC_EVENT`.
- **Fields of these logs that aren't in the table are an error.** For `Z`, `client_header_names` and `request_body_len`,
  which SigmaHQ's rules use, the error says why: it isn't known how they are stored
  ([#129](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/129)).

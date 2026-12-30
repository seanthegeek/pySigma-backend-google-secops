# DNS, proxy and web server rules

Rules with `category: dns`, `proxy` or `webserver` don't say which product recorded the events. The `secops_udm`
pipeline maps their fields to the UDM fields that Google's parsers for these products mostly agree on
([#227](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/227),
[#228](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/228),
[#229](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/229)). A rule that also names a
[product](products.md) with mappings of its own doesn't get these.

The [event types](event-types.md) are `NETWORK_DNS` for DNS rules, `NETWORK_HTTP` for proxy rules, and `NETWORK_HTTP` or
`NETWORK_CONNECTION` for web server rules.

## Fields

| Category | Sigma field | UDM field |
| --- | --- | --- |
| `dns` | `query` | `network.dns.questions.name` |
| `proxy` | `c-uri`, `cs-uri` | `target.url` |
| `proxy` | `c-uri-stem`, `cs-uri-stem`, `c-uri-query`, `cs-uri-query`, `c-uri-extension` | `target.url` |
| `proxy` | `c-useragent` | `network.http.user_agent` |
| `proxy` | `cs-method` | `network.http.method` |
| `proxy` | `cs-host`, `r-dns` | `target.hostname` |
| `proxy` | `cs-referrer` | `network.http.referral_url` |
| `proxy` | `sc-status` | `network.http.response_code` |
| `proxy` | `src_ip`, `c-ip` | `principal.ip` |
| `proxy` | `dst_ip` | `target.ip` |
| `webserver` | `cs-uri` | `target.url` |
| `webserver` | `cs-uri-stem`, `cs-uri-query` | `target.url` |
| `webserver` | `cs-user-agent` | `network.http.user_agent` |
| `webserver` | `cs-method` | `network.http.method` |
| `webserver` | `cs-referer` | `network.http.referral_url` |
| `webserver` | `sc-status` | `network.http.response_code` |
| `webserver` | `cs-username` | `principal.user.userid` |
| `webserver` | `c-ip` | `principal.ip` |
| `webserver` | `s-ip` | `target.ip` |
| `webserver` | `s-port` | `target.port` |

`cs-cookie`, `cs-version` and `cs-content-type`, and `cs-host` in web server rules, are errors that say why, because
Google's pages don't give one field for them. If your parser fills one, write that UDM field in the rule, or map the
Sigma field to it in a [pipeline of your own](custom-pipelines.md) that runs before `secops_udm`.

## Conditions on the URL

SecOps has one field for the URL, `target.url`. Depending on the product, it holds a full URL
(`https://example.com/a?b=1`), a URL without the scheme (`example.com/a?b=1`) or only the path and the query string
(`/a?b=1`). So a condition on the URL or a part of it becomes a pattern that finds all three:

| In the rule | What the query looks for | Query (`prepend_metadata=False`) |
| --- | --- | --- |
| `c-uri: /admin/get.php` | the path and the query string together | `target.url = /^([a-z]+:\/\/)?[^\/?]*\/admin\/get\.php$/ nocase` |
| `cs-uri-query\|startswith: /api/` | the start of the path | `target.url = /^([a-z]+:\/\/)?[^\/?]*\/api\// nocase` |
| `cs-uri-query\|startswith: 'cmd='` | the start of the query string | `target.url = /^[^?]*\?cmd=/ nocase` |
| `cs-uri-query: null` | no query string | `target.url != /\?./` |
| `cs-uri-stem: /a.php` | the path, with any query string or none | `target.url = /^([a-z]+:\/\/)?[^\/?]*\/a\.php(\?.*)?$/ nocase` |
| `cs-uri-stem\|endswith: .jsp` | the end of the path | `target.url = /^([a-z]+:\/\/)?([^\/?]*[^\/?:])?\/[^?]*\.jsp(\?.*)?$/ nocase` |
| `c-uri-extension: [exe, dll]` | a path that ends in `.exe` or `.dll` | `target.url = /^([a-z]+:\/\/)?([^\/?]*[^\/?:])?\/[^?]*\.(exe\|dll)(\?.*)?$/ nocase` |
| `cs-uri-query\|contains: cmd=` | the text anywhere in the URL | `target.url = /cmd=/ nocase` |

- **A value that starts with `/`** on `c-uri`, `cs-uri`, `c-uri-query` or `cs-uri-query` is read as a path, because web
  server rules often write one in `cs-uri-query`. On the two query fields, any other value is what follows the `?`.
- **These are looked for in the whole URL, as they are written:** `|contains`, `|re` on any field but
  `c-uri-extension`, `|endswith` on the URL and query fields, and a value on `c-uri` or `cs-uri` that doesn't start with
  `/`.
- **`null`, an empty string, `|exists` and `*` alone** ask whether the URL has a query string on `c-uri-query` and
  `cs-uri-query`. On the other URL fields they ask whether `target.url` is set.
- **A value that can't be read this way is an error**, for example a `cs-uri-stem` that has to start with something
  other than `/`, or a `c-uri-extension` with a dot in front.
- **A rule with one of these patterns can't be saved** with `to_dict()` after it was converted: pySigma then gives an
  error.
- **A rule for [Zeek's HTTP log](products.md#zeek)** has the same patterns for `uri` and `c-uri`.
- **In a correlation rule**, `c-uri` and `cs-uri` can be used to group by or to count, as `target.url`. The fields for a
  part of the URL are an error there.

## Limits

- **A path isn't always in the log.** For HTTPS, a client asks a proxy only for a
  [host and a port](https://www.rfc-editor.org/rfc/rfc9110#section-9.3.6). A proxy that doesn't decrypt the traffic
  can't log the path, so a rule that asks for one finds nothing there.
- **Proxy rules don't find all web traffic.** They search `NETWORK_HTTP` events, and Google's parsers give URL logs of
  [Palo Alto Networks firewalls](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/pan-firewall)
  and events of
  [Symantec Web Security Service](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/symantec-wss)
  the type `NETWORK_CONNECTION`. To find those too, give the rule its own
  [`event_types`](event-types.md#how-the-filter-is-chosen): `event_types: [NETWORK_HTTP, NETWORK_CONNECTION]`. Don't do
  that with a rule that looks for a missing value, such as SigmaHQ's `proxy_ua_empty.yml`, which looks for an empty
  user agent: it would match nearly every network connection.
- **Access logs that don't name the server are probably missed.** Google's parsers for
  [Apache](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/apache) and
  [nginx](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/nginx) give a request the type
  `NETWORK_HTTP` only when the log says where it went. The common log format in
  [Apache's documentation](https://httpd.apache.org/docs/2.4/logs.html) and
  [nginx's `combined` format](https://nginx.org/en/docs/http/ngx_http_log_module.html) don't have the server's name or
  address.
- **A rule that needs the URL to start with `http`** misses events whose URL is stored without the scheme.
- **Some parsers store a field elsewhere:**
  - [Netskope](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/netskope-webproxy) keeps
    `cs-host` in `additional.fields`;
  - [Blue Coat](https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/bluecoat-webproxy-changelog) stores
    a host that is an IP address in `target.ip`;
  - [Tomcat](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/tomcat) keeps the query string in
    `additional.fields`;
  - [Corelight](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/corelight) and
    [Akamai](https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/akamai-dns-changelog) store DNS answers
    in `network.dns.answers.name`, and a rule's `answer` is `network.dns.answers.data`.
- **IIS user agents have spaces.** IIS logs have `+` in place of the
  [spaces in a user agent](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/iis), and
  [Google's parser](https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/iis-changelog) turns each `+`
  into a space. So a rule that looks for a user agent with `+` in it doesn't find it.

"""Expand in-scope surface from OpenAPI specs, GraphQL schemas, and JavaScript bundles.

Every request goes through the campaign client, which checks the signed charter first.
Out-of-origin URLs are recorded on the ledger and are never sent.
"""
import json
import os
import re
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

from charter import Refused
from .findings import make_finding
from .scope_gate import fatal_scope


SPEC_PATHS = (
    "/openapi.json", "/openapi.yaml", "/swagger.json", "/swagger.yaml",
    "/api-docs/swagger.json", "/v2/api-docs",
)
GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/gql")
STATIC_FILE = re.compile(r"\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|woff2?|map|html?)$", re.I)
SENSITIVE_NAME = re.compile(
    r"(?i)(password|passwd|secret|token|ssn|social|credit|card|cvv|apikey|private|"
    r"session|auth|salary|phone|email|address|dob)"
)
PLACEHOLDER = re.compile(r"\$\{([^}]+)\}|\{([A-Za-z_][A-Za-z0-9_]*)\}|:([A-Za-z_][A-Za-z0-9_]*)")
INTROSPECTION = (
    "query{__schema{queryType{name}mutationType{name}types{kind name "
    "fields{name args{name}type{name kind ofType{name kind ofType{name kind}}}}}}}"
)


def _helpers():
    from .workers import observe, url_for
    return observe, url_for


def _origin(client):
    raw = client.target or ""
    if not raw and client.charter.get("allow"):
        raw = client.charter["allow"][0]
    parts = urlsplit(raw)
    if parts.scheme and parts.netloc:
        return f"{parts.scheme}://{parts.netloc}"
    return raw.rstrip("/")


def same_origin(left, right):
    first, second = urlsplit(left), urlsplit(right)
    if first.scheme not in {"http", "https"} or second.scheme not in {"http", "https"}:
        return False
    if (first.hostname or "").lower() != (second.hostname or "").lower():
        return False

    def port(parts):
        return parts.port or (443 if parts.scheme == "https" else 80)

    return port(first) == port(second)


def _param_name(value):
    name = re.sub(r"[^A-Za-z0-9_]", "", str(value or "").split(".", 1)[0])[:40]
    if re.fullmatch(r"[A-Za-z0-9_]{1,40}", name):
        return name
    return ""


def _rewrite_path(path):
    names = []

    def take(match):
        name = _param_name(match.group(1) or match.group(2) or match.group(3))
        if name:
            names.append(name)
        return "1"

    return PLACEHOLDER.sub(take, path or "/"), names


def concrete_url(raw, base):
    """Turn a literal, template, or relative URL into a fetchable http(s) URL plus param names."""
    text = str(raw or "").strip()
    if not text or text.lower().startswith(("javascript:", "mailto:", "data:", "#")):
        return "", []
    text = text.split("#", 1)[0].strip()
    absolute = urljoin(base, text) if base else text
    parts = urlsplit(absolute)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return "", []
    path, names = _rewrite_path(parts.path or "/")
    if not path.startswith("/"):
        path = "/" + path
    if STATIC_FILE.search(path):
        return "", []
    query_names = [_param_name(name) for name, _value in parse_qsl(parts.query, keep_blank_values=True)]
    names.extend(name for name in query_names if name)
    rebuilt = f"{parts.scheme}://{parts.netloc}{path}"
    if parts.query:
        rebuilt += "?" + parts.query
    return rebuilt, names


def admit(client, url, intent="surface"):
    """True when the signed charter allows this URL. Refusals are recorded and not sent."""
    if not isinstance(url, str) or not url:
        return False
    try:
        client.enforce(url)
    except Refused as exc:
        if fatal_scope(str(exc)):
            raise
        if client.store is not None:
            client.store.note_block(client.campaign_id, url, str(exc), intent)
        return False
    return True


def _keep(client, exchange, finding, findings, lines):
    observe, _url_for = _helpers()
    found, text = observe(client, exchange)
    findings.extend(found)
    if text:
        lines.append(text)
    if finding and exchange is not None and not exchange.blocked and not exchange.skipped:
        stored = client.keep(exchange, finding)
        if stored:
            findings.append(stored)
            lines.append(f"finding: {stored['title']} proven={'true' if stored.get('proven') else 'false'} run={stored['run_id']}")
    return findings, lines


def _result(lines, findings, fallback):
    from .workers import StepResult
    return StepResult("\n".join(line for line in lines if line) or fallback, findings)


def load_spec(text):
    raw = str(text or "").strip()
    if not raw:
        return None
    if raw[:1] in "{[":
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return data if isinstance(data, dict) else None
    try:
        import yaml
    except ImportError:
        return None
    try:
        data = yaml.safe_load(raw)
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _resolve(item, spec, depth=0):
    if not isinstance(item, dict) or depth > 4:
        return item if isinstance(item, dict) else {}
    ref = item.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return item
    node = spec
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict):
            return {}
        node = node.get(part)
    if isinstance(node, dict):
        return _resolve(node, spec, depth + 1)
    return {}


def _schema_names(schema, spec, depth=0):
    schema = _resolve(schema, spec, depth)
    names = []
    if not isinstance(schema, dict) or depth > 4:
        return names
    for name in schema.get("properties") or {}:
        if isinstance(name, str):
            names.append(name)
    for key in ("items", "additionalProperties"):
        nested = schema.get(key)
        if isinstance(nested, dict):
            names.extend(_schema_names(nested, spec, depth + 1))
    for option in list(schema.get("allOf") or [])[:6] + list(schema.get("oneOf") or [])[:4]:
        if isinstance(option, dict):
            names.extend(_schema_names(option, spec, depth + 1))
    return names


def _operation_params(operation, path_item, spec):
    names = []
    blobs = list(path_item.get("parameters") or []) + list(operation.get("parameters") or [])
    for item in blobs:
        item = _resolve(item, spec)
        name = item.get("name") if isinstance(item, dict) else None
        if isinstance(name, str):
            names.append(name)
        if isinstance(item, dict) and str(item.get("in") or "").lower() == "body":
            names.extend(_schema_names(item.get("schema"), spec))
    body = _resolve(operation.get("requestBody"), spec) if isinstance(operation.get("requestBody"), dict) else {}
    content = body.get("content") if isinstance(body, dict) else {}
    if isinstance(content, dict):
        for media in content.values():
            if isinstance(media, dict):
                names.extend(_schema_names(media.get("schema"), spec))
    clean = []
    for name in names:
        token = _param_name(name)
        if token and token not in clean:
            clean.append(token)
    return clean[:12]


def _servers(spec, origin):
    found = []
    servers = spec.get("servers")
    if isinstance(servers, list):
        for item in servers[:6]:
            url = item.get("url") if isinstance(item, dict) else item
            if not isinstance(url, str) or not url.strip():
                continue
            absolute = urljoin(origin.rstrip("/") + "/", url.strip())
            parts = urlsplit(absolute)
            if parts.scheme in {"http", "https"} and parts.netloc:
                found.append(f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}")
    host = spec.get("host")
    if isinstance(host, str) and host.strip():
        schemes = spec.get("schemes") if isinstance(spec.get("schemes"), list) else []
        scheme = "https" if "https" in schemes else (schemes[0] if schemes else urlsplit(origin).scheme or "http")
        if scheme not in {"http", "https"}:
            scheme = "http"
        base = spec.get("basePath") if isinstance(spec.get("basePath"), str) else ""
        prefix = base if base.startswith("/") else "/" + str(base or "")
        found.append(f"{scheme}://{host.strip()}{prefix.rstrip('/')}")
    if origin:
        found.append(origin.rstrip("/"))
    unique = []
    for item in found:
        if item not in unique:
            unique.append(item)
    return unique[:6]


def spec_operations(spec, origin):
    """Parse OpenAPI v3 or Swagger v2 into method, path, absolute URL, and parameter names."""
    if not isinstance(spec, dict):
        return []
    version = str(spec.get("openapi") or spec.get("swagger") or "")
    if not version.startswith(("2.", "3.")):
        if "paths" not in spec:
            return []
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return []
    operations = []
    for path, item in list(paths.items())[:80]:
        if not isinstance(path, str) or not path.startswith("/") or not isinstance(item, dict):
            continue
        concrete, path_params = _rewrite_path(path)
        if not re.fullmatch(r"/[A-Za-z0-9._~/-]*", concrete) or "//" in concrete:
            continue
        for method, operation in item.items():
            verb = str(method or "").lower()
            if verb not in {"get", "post", "put", "patch", "delete", "head", "options"}:
                continue
            if not isinstance(operation, dict):
                continue
            params = list(path_params)
            for name in _operation_params(operation, item, spec):
                if name not in params:
                    params.append(name)
            for server in _servers(spec, origin):
                url = server.rstrip("/") + concrete
                query = [name for name in params if name not in path_params]
                sample = url
                if query:
                    sample = url + "?" + urlencode({name: "1" for name in query[:8]})
                operations.append({
                    "method": verb.upper(), "path": concrete, "url": sample,
                    "params": params[:12],
                })
                if len(operations) >= 80:
                    return operations
    return operations


def import_spec_source(client, source, findings, lines, intent="import OpenAPI spec"):
    """Load one spec from a local file or an in-scope URL and admit its operations."""
    text = ""
    source = str(source or "").strip()
    if not source:
        return 0
    if source.startswith(("http://", "https://")):
        if not admit(client, source, intent):
            return 0
        exchange = client.send("GET", source, intent=intent, use_session=False)
        _keep(client, exchange, None, findings, lines)
        if exchange is None or exchange.blocked or exchange.skipped or exchange.status >= 400:
            return 0
        text = exchange.body or ""
    else:
        path = Path(source)
        if not path.is_file() or path.stat().st_size > 2_000_000:
            return 0
        try:
            text = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError):
            return 0
        lines.append(f"openapi: loaded local spec {path.name}")
    spec = load_spec(text)
    if spec is None:
        return 0
    origin = _origin(client)
    ledger = getattr(client, "ledger", None)
    admitted = 0
    for operation in spec_operations(spec, origin):
        url = operation["url"]
        if not admit(client, url, intent):
            if ledger is not None and origin and not same_origin(origin + "/", url):
                ledger.record_foreign(url, source="openapi")
            continue
        if ledger is not None:
            ledger.record_surface(url, operation["params"], operation["method"])
        admitted += 1
    if admitted:
        lines.append(f"openapi: admitted {admitted} in-scope operations from spec")
    return admitted


def import_specs(client, findings, lines):
    """Pull operator-supplied and well-known specs through the charter gate into the ledger."""
    ledger = getattr(client, "ledger", None)
    if ledger is not None and ledger.specs_imported:
        return 0
    if ledger is not None:
        ledger.specs_imported = True
    sources = []
    env = os.environ.get("CHARTER_OPENAPI_SPEC", "").strip()
    if env:
        sources.append(env)
    origin = _origin(client)
    if ledger is not None:
        for row in ledger.endpoints.values():
            path = (row.get("path") or "").lower()
            if any(token in path for token in ("openapi", "swagger", "api-docs")):
                sources.append(row.get("url") or "")
    if origin:
        for path in SPEC_PATHS:
            sources.append(origin + path)
    seen, total = set(), 0
    for source in sources:
        if not source or source in seen:
            continue
        seen.add(source)
        total += import_spec_source(client, source, findings, lines)
        if len(seen) >= 8:
            break
    return total


def _script_srcs(page_url, body):
    found = []
    pattern = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))""", re.I)
    for match in pattern.finditer(str(body or "")[:150000]):
        raw = (match.group(1) or match.group(2) or match.group(3) or "").strip()
        if not raw or raw.lower().startswith(("javascript:", "data:", "#")):
            continue
        absolute = urljoin(page_url, raw.split("#", 1)[0])
        parts = urlsplit(absolute)
        if parts.scheme not in {"http", "https"}:
            continue
        if absolute not in found:
            found.append(absolute)
        if len(found) >= 8:
            break
    return found


def parse_js(text, base_url):
    """Statically extract candidate endpoints, routes, and parameter names from one bundle."""
    blob = str(text or "")[:200000]
    literals = []

    def add(raw):
        if isinstance(raw, str) and raw.strip() and raw not in literals:
            literals.append(raw.strip())

    patterns = (
        re.compile(r"""\bfetch\s*\(\s*(['"`])([^'"`\n]+)\1""", re.I),
        re.compile(r"""\baxios(?:\.(?:get|post|put|patch|delete|head|options))?\s*\(\s*(['"`])([^'"`\n]+)\1""", re.I),
        re.compile(r"""\.open\s*\(\s*['"][A-Z]+['"]\s*,\s*(['"`])([^'"`\n]+)\1""", re.I),
        re.compile(r"""\b(?:url|uri|endpoint|route|path)\s*[:=]\s*(['"`])([^'"`\n]+)\1""", re.I),
        re.compile(r"""(['"`])(/(?:api|rest|graphql|gql|auth|admin|v\d+)/[A-Za-z0-9._~/{}$:-]*)\1"""),
    )
    for pattern in patterns:
        for match in pattern.finditer(blob):
            add(match.group(2) if match.lastindex and match.lastindex >= 2 else match.group(1))
    same, foreign = [], []
    seen = set()
    for raw in literals:
        url, names = concrete_url(raw, base_url)
        if not url or url in seen:
            continue
        seen.add(url)
        entry = {"url": url, "params": names[:12], "raw": raw}
        if same_origin(base_url, url):
            same.append(entry)
        else:
            foreign.append(entry)
        if len(same) + len(foreign) >= 40:
            break
    return {"same": same, "foreign": foreign}


def apply_js_routes(client, discoveries, intent="javascript route discovery"):
    """Admit same-origin JS routes into the ledger. Foreign URLs are recorded, never requested."""
    ledger = getattr(client, "ledger", None)
    admitted = 0
    for item in discoveries.get("foreign") or []:
        if ledger is not None:
            ledger.record_foreign(item["url"], source="js")
    for item in discoveries.get("same") or []:
        url = item["url"]
        if not admit(client, url, intent):
            continue
        if ledger is not None:
            ledger.record_surface(url, item.get("params") or [], "GET")
        admitted += 1
    return admitted


def harvest_scripts(task, client, pages, findings, lines):
    """Fetch same-origin script bundles discovered on recon pages and add their routes."""
    intent = task.get("intent") if isinstance(task, dict) else "javascript route discovery"
    ledger = getattr(client, "ledger", None)
    seen, fetched = set(), 0
    for exchange in pages or []:
        if exchange is None or exchange.blocked or exchange.skipped or not exchange.url:
            continue
        for src in _script_srcs(exchange.url, exchange.body or ""):
            if src in seen:
                continue
            seen.add(src)
            if not same_origin(exchange.url, src):
                if ledger is not None:
                    ledger.record_foreign(src, source="script")
                continue
            if ledger is not None:
                from .ledger import _key as endpoint_key
                if endpoint_key(src) in ledger.fetched:
                    continue
            if not admit(client, src, intent):
                continue
            script = client.send("GET", src.split("#", 1)[0], intent=intent, use_session=False)
            fetched += 1
            _keep(client, script, None, findings, lines)
            if script is None or script.blocked or script.skipped:
                continue
            parts = urlsplit(exchange.url)
            base = f"{parts.scheme}://{parts.netloc}/"
            discoveries = parse_js(script.body or "", base)
            admitted = apply_js_routes(client, discoveries, intent)
            if admitted or discoveries.get("foreign"):
                lines.append(
                    f"js: {urlsplit(src).path or '/'} routes={admitted} "
                    f"out_of_origin={len(discoveries.get('foreign') or [])}"
                )
            if fetched >= 8:
                return fetched
    return fetched


def _graphql_urls(client, task=None):
    _, url_for = _helpers()
    found, seen = [], set()

    def add(url):
        if not url or url in seen:
            return
        seen.add(url)
        found.append(url)

    supplied = task.get("url") if isinstance(task, dict) else ""
    if isinstance(supplied, str) and supplied.startswith(("http://", "https://")):
        add(supplied.split("?")[0])
    ledger = getattr(client, "ledger", None)
    if ledger is not None:
        for row in ledger.endpoints.values():
            path = (row.get("path") or "").lower()
            if "graphql" in path or path.rstrip("/").endswith("/gql"):
                add((row.get("url") or "").split("?")[0])
    for path in GRAPHQL_PATHS:
        add(url_for(client, path))
    return found[:6]


def _schema_fields(schema):
    types = {}
    query_name = ""
    data = schema.get("data") if isinstance(schema, dict) else None
    root = data.get("__schema") if isinstance(data, dict) else None
    if not isinstance(root, dict):
        root = schema.get("__schema") if isinstance(schema, dict) else None
    if not isinstance(root, dict):
        return "", types
    query = root.get("queryType") if isinstance(root.get("queryType"), dict) else {}
    query_name = str(query.get("name") or "Query")
    for item in list(root.get("types") or [])[:80]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        if not name or name.startswith("__"):
            continue
        fields = []
        for field in list(item.get("fields") or [])[:40]:
            if isinstance(field, dict) and isinstance(field.get("name"), str):
                fields.append(field["name"])
        types[name] = fields
    return query_name, types


def _sensitive(name):
    return bool(SENSITIVE_NAME.search(str(name or "")))


def _graphql_payload(body):
    try:
        data = json.loads(body or "")
    except (json.JSONDecodeError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _auth_error(payload):
    errors = payload.get("errors") if isinstance(payload, dict) else None
    if not isinstance(errors, list):
        return False
    blob = json.dumps(errors).lower()
    return any(word in blob for word in ("unauth", "forbidden", "denied", "login", "permission", "access"))


def _sensitive_keys(value, depth=0):
    found = []
    if depth > 6:
        return found
    if isinstance(value, dict):
        for key, item in list(value.items())[:40]:
            if _sensitive(key) and item not in (None, "", [], {}):
                found.append(str(key))
            found.extend(_sensitive_keys(item, depth + 1))
    elif isinstance(value, list):
        for item in value[:20]:
            found.extend(_sensitive_keys(item, depth + 1))
    return found


def _probes(query_name, types):
    queries = types.get(query_name) or types.get("Query") or []
    built = []
    for field in queries:
        if _sensitive(field):
            built.append("{%s}" % field)
        if len(built) >= 4:
            return built
    for field in queries:
        # Best-effort: treat similarly named fields as objects with sensitive children.
        children = [name for name in (types.get(field[:1].upper() + field[1:]) or []) if _sensitive(name)]
        if not children:
            for type_name, fields in types.items():
                if type_name.lower().rstrip("s") == field.lower().rstrip("s"):
                    children = [name for name in fields if _sensitive(name)]
                    break
        if children:
            built.append("{%s{%s}}" % (field, " ".join(children[:4])))
        if len(built) >= 4:
            break
    return built[:4]


def review_graphql(client, findings, lines, task=None):
    """Introspect in-scope GraphQL endpoints and bind misconfiguration findings to captures."""
    ledger = getattr(client, "ledger", None)
    intent = (task or {}).get("intent") if isinstance(task, dict) else None
    intent = intent or "GraphQL schema review"
    reviewed = 0
    for url in _graphql_urls(client, task):
        path = urlsplit(url).path or "/"
        if ledger is not None and ledger.attempted(path, "graphql"):
            continue
        if not admit(client, url, intent):
            if ledger is not None:
                ledger.mark(path, "graphql", "refused")
            continue
        if ledger is not None:
            ledger.record_surface(url, [], "POST")
        intro = client.send("POST", url, body={"query": INTROSPECTION}, intent=intent, use_session=False)
        payload = _graphql_payload(intro.body if intro else "")
        schema_ok = isinstance(payload, dict) and isinstance((payload.get("data") or {}).get("__schema"), dict)
        finding = None
        if intro is not None and not intro.blocked and not intro.skipped and schema_ok:
            finding = make_finding(
                "GraphQL introspection is enabled", "Medium",
                f"POST {path} returned a full __schema listing. The schema body stays in the capture.",
                "Anyone who can reach this endpoint can enumerate types, fields, and mutations.",
                "Send an introspection query to the approved GraphQL URL with no session.",
                "Disable introspection in production and require authentication for schema access.",
                proven=True, check="graphql", endpoint=path)
        _keep(client, intro, finding, findings, lines)
        reviewed += 1
        query_name, types = _schema_fields(payload or {})
        if schema_ok:
            lines.append(f"graphql: {path} types={len(types)}")
        for query in _probes(query_name, types):
            probe = client.send("POST", url, body={"query": query}, intent=intent, use_session=False)
            data = _graphql_payload(probe.body if probe else "")
            keys = _sensitive_keys((data or {}).get("data")) if data and not _auth_error(data) else []
            extra = None
            if probe is not None and not probe.blocked and not probe.skipped and keys:
                unique = sorted({key.lower() for key in keys})
                if len(unique) >= 2:
                    extra = make_finding(
                        "GraphQL response exposes excessive data", "High",
                        f"POST {path} returned multiple sensitive fields ({', '.join(sorted(set(keys))[:6])}) "
                        "with no session. Values stay in the capture.",
                        "An unauthenticated caller can read more account data than the operation needs.",
                        "Repeat the captured GraphQL query on the approved origin with no cookie or bearer token.",
                        "Authorize each field on the server and return only the data the caller is allowed to see.",
                        proven=True, check="graphql", endpoint=path)
                else:
                    extra = make_finding(
                        "Sensitive GraphQL field is readable without authorization", "High",
                        f"POST {path} returned {keys[0]} with no session. The value stays in the capture.",
                        "A sensitive field is reachable without proving who the caller is.",
                        "Repeat the captured GraphQL query on the approved origin with no cookie or bearer token.",
                        "Require a session and authorize the field before resolving it.",
                        proven=True, check="graphql", endpoint=path)
            _keep(client, probe, extra, findings, lines)
        if ledger is not None:
            proven = any(item.get("check") == "graphql" and item.get("proven") for item in findings)
            ledger.mark(path, "graphql", "proven" if proven else "checked")
        if reviewed >= 3:
            break
    if ledger is not None:
        ledger.graphql_done = True
    return reviewed


def expand_surface(client, findings, lines):
    """OpenAPI import then GraphQL review, before the parameter matrix runs."""
    import_specs(client, findings, lines)
    review_graphql(client, findings, lines)


def run_graphql(task, client):
    findings, lines = [], []
    review_graphql(client, findings, lines, task=task)
    return _result(lines, findings, "no in-scope GraphQL schema")

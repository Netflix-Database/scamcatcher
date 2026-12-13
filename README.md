# scamcatcher

A Traefik middleware plugin that answers requests for secrets bots go looking for (`/.env`, backups, keys,
`.git/config`, heapdumps, …) with believable fake files, and reports every hit to the
[Netdb event stream](https://github.com/Netflix-Database/Netdb-Events), where they show up live on the Scammer Watch page.

Every request is checked by its path alone, before the backend sees it: a normal request costs one map
lookup and two suffix checks (about 80 ns compiled, no allocations) and is then passed on unchanged.

It catches requests whose path matches one of `paths`, publishes a `netdb.security.http.probe` CloudEvent (the path as `subject`, the client IP and request details in `data`) and answers the request
itself, so the backend never sees it.

The fake files come from [`templates/`](templates/), one folder per bait:

```
templates/
  env/
    paths.txt          # which URLs this bait answers, one pattern per line
    laravel.env        # a variant; one is picked at random per request
    node.env
    django.env
    symfony.env
  backup-zip/
    paths.txt
    site-backup.zip/   # a folder variant: its files are rendered and zipped
      site/.env
      site/database.sql
```

To add a bait, add a folder with a `paths.txt` and one or more templates. To add a variant, drop another
file next to the existing ones. Files starting with `_` and `README.md` are ignored. Then run
`go generate ./...`: the folder is compiled into the plugin as `templates_gen.go`, and `go test` fails while
that file is out of date.

The plugin uses the compiled-in templates unless `templatesDir` points at a folder of your own, which then
replaces them completely (copy `templates/` as a starting point). If that folder can't be read, the plugin
logs it and falls back to the compiled-in templates. A folder is read when Traefik builds the middleware,
so changes to it need a config reload or restart.

**How a variant is served** depends on its name:

| Variant name | Served as |
| --- | --- |
| folder ending in `.zip` | zip of the folder's rendered files |
| folder ending in `.tar.gz` / `.tgz` | gzipped tar of the folder's rendered files |
| `*.hprof` | Java heapdump; every line becomes a string record |
| `*.sqlite`, `*.db` | SQLite header followed by the lines |
| `*.json`, `*.tfstate` / `*.xml` / `*.html` / `*.yml` / `*.sql` | that content type |
| anything else | `text/plain` |

**Placeholders.** Named ones get one value per request, so a password is the same everywhere it appears in
that response; they are random and worthless.

| Placeholder | Example |
| --- | --- |
| `{{domain}}`, `{{app}}` | `netdb.at`, `netdb` (from the request host or `baitDomain`) |
| `{{mail_host}}`, `{{mail_user}}`, `{{mail_password}}` | `smtp.netdb.at`, `noreply-1a2b3c4d@netdb.at` |
| `{{canary}}` | `1a2b3c4d`, the id inside `mail_user` |
| `{{db_host}}`, `{{db_name}}`, `{{db_user}}`, `{{db_password}}`, `{{db_root_password}}` | |
| `{{redis_password}}`, `{{jwt_secret}}`, `{{app_key}}`, `{{secret_key}}` | Laravel `base64:` key, Django key |
| `{{aws_access_key}}`, `{{aws_secret_key}}`, `{{stripe_pk}}`, `{{stripe_sk}}` | `AKIA…`, `sk_live_…` |
| `{{npm_token}}`, `{{github_token}}`, `{{deploy_password}}` | `npm_…`, `ghp_…` |
| `{{ssh_rsa_key}}`, `{{ssh_ed25519_key}}`, `{{tls_key}}` | PEM blocks of random bytes (not usable keys) |
| `{{internal_ip}}`, `{{uuid}}`, `{{now}}`, `{{date}}`, `{{year}}`, `{{timestamp}}` | |

Generators produce a fresh value every time they appear:

| Generator | |
| --- | --- |
| `{{alnum:24}}`, `{{hex:16}}`, `{{base64:32}}`, `{{digits:6}}` | random string; hex and base64 count bytes |
| `{{bcrypt}}`, `{{new_uuid}}` | a bcrypt-looking hash, a new UUID |
| `{{ago:36h}}`, `{{ago:90d}}`, `{{ago:2d:02/Jan/2006}}` | a past time, optionally with a Go time layout |

Unknown placeholders are left as they are; `go test` fails on any template that uses one.

The mail login is the canary: every bait that has a mail field should use `{{mail_user}}` and
`{{mail_host}}`. When a bot later tries that login on the mail server, the page shows which download it came from.

**Fake login pages.** `wp-login`, `phpmyadmin` and `admin-login` serve login forms (`/wp-login.php`,
`/phpmyadmin/`, `/administrator/`, `/admin.php`, …). A folder becomes a login form when it has a
`_login.txt` listing the form fields that hold the username, one per line. A form POST to one of its paths:

- publishes a `netdb.security.http.login` event (`loginEventType`) with the username as `data.user`;
- answers with the form again, with `{{login_error}}` filled in from the folder's `_error.html`.

Only the username field is taken from the body; the password is never stored, reported or echoed. Bodies
over 16 KB and non-form bodies are reported without a username. A GET is reported as a normal probe. If a
username tried matches a `mail_user` an earlier bait handed out, the page links the two.

The login paths are answered before the backend, so only list paths your apps don't really serve.

Matches without a bait folder (the default `paths`, `/wp-admin.php`) get `statusCode` (404).

| Option | Default | |
| --- | --- | --- |
| `eventUrl` | required | the topic's publish URL, e.g. `http://events:8080/topics/netdb.security/events` |
| `topicKey` | | a key of that topic, sent as `Netdb-Topic-Key` |
| `source` | `/traefik/scamcatcher` | CloudEvents `source` |
| `eventType` | `netdb.security.http.probe` | CloudEvents `type` |
| `loginEventType` | `netdb.security.http.login` | `type` of a POST to a fake login page |
| `templatesDir` | | a templates folder to use instead of the compiled-in ones, see above |
| `paths` | `/wp-admin.php` | extra paths to catch without a bait; case-insensitive; `*x` ends with, `x*` starts with, `*x*` contains |
| `fakeFiles` | `true` | serve fake files; `false` answers every match with `statusCode` |
| `baitDomain` | the request's domain | domain in the fake mail username |
| `baitMailHost` | `smtp.<baitDomain>` | `MAIL_HOST` in the fake file; point it at the real mail server to catch the follow-up login |
| `statusCode` | `404` | answer for matches without a bait |
| `passThrough` | `false` | report only, let the request continue to the backend (no fake files) |
| `ipHeader` | | header holding the client IP, e.g. `CF-Connecting-IP`; otherwise the TCP peer |
| `timeoutMs`, `maxInFlight` | `3000`, `32` | reporting is async; if more than `maxInFlight` reports are pending, new ones are dropped |

## Install

**From the plugin catalog.** The repo must be public at `github.com/Netflix-Database/scamcatcher`, have
the GitHub topic `traefik-plugin` and a version tag; the catalog picks it up within a day. Then, in the
static config:

```yaml
experimental:
  plugins:
    scamcatcher:
      moduleName: github.com/Netflix-Database/scamcatcher
      version: v0.1.0
```

**As a local plugin.** Mount this repo into the Traefik container at
`/plugins-local/src/github.com/Netflix-Database/scamcatcher` and use `localPlugins` instead:

```yaml
experimental:
  localPlugins:
    scamcatcher:
      moduleName: github.com/Netflix-Database/scamcatcher
```

Either way the templates are compiled in, so nothing else needs mounting.

The middleware in the dynamic config:

```yaml
http:
  middlewares:
    scamcatcher:
      plugin:
        scamcatcher:
          eventUrl: http://events:8080/topics/netdb.security/events
          topicKey: ntk_change-me
          baitMailHost: smtp.netdb.at
```

To use your own templates, mount a folder and set `templatesDir`.

To cover every site at once, attach it to the entrypoint instead of each router:

```yaml
entryPoints:
  websecure:
    http:
      middlewares:
        - scamcatcher@file
```

## Development

```bash
go generate ./...   # after changing templates/
go test ./...
```

The plugin runs in Traefik's Yaegi interpreter, so it uses the standard library only: no dependencies in `go.mod`.

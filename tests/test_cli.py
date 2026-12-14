from panoptes.cli import main


def test_plugins_command_lists(capsys):
    assert main(["plugins"]) == 0
    out = capsys.readouterr().out
    assert "security-headers" in out
    assert "reflected-xss" in out


def test_providers_command_lists(capsys):
    assert main(["providers"]) == 0
    out = capsys.readouterr().out
    assert "openai" in out
    assert "ollama" in out


def test_scan_without_authorization_refuses(capsys):
    # No --i-am-authorized => exit code 3, no network touched.
    rc = main(["scan", "https://example.com"])
    assert rc == 3
    err = capsys.readouterr().err
    assert "authorization" in err.lower()


def test_scan_requires_target(capsys):
    rc = main(["scan"])
    assert rc == 2


def test_payloads_command_lists(capsys):
    assert main(["payloads"]) == 0
    out = capsys.readouterr().out
    assert "xss" in out and "ssrf" in out


def test_hunt_without_authorization_refuses(capsys):
    rc = main(["hunt", "https://example.com", "--no-brain"])
    assert rc == 3
    assert "authorization" in capsys.readouterr().err.lower()


def test_brain_stats_empty(tmp_path, capsys):
    db = str(tmp_path / "b.db")
    rc = main(["brain", "stats", "https://example.com", "--brain", db])
    assert rc == 0
    out = capsys.readouterr().out
    assert "runs: 0" in out


def test_portscan_without_authorization_refuses(capsys):
    rc = main(["portscan", "127.0.0.1", "--allow-private"])
    assert rc == 3
    assert "authoriz" in capsys.readouterr().err.lower()


def test_portscan_runs_and_outputs_json(capsys):
    # Port 1 is (almost certainly) closed; just assert it runs and emits JSON.
    rc = main(["portscan", "127.0.0.1", "--i-am-authorized", "--allow-private",
               "--no-nmap", "--ports", "1", "--format", "json"])
    assert rc == 0
    import json
    data = json.loads(capsys.readouterr().out)
    assert data["host"] == "127.0.0.1"
    assert data["method"] == "connect"


def test_subdomains_keeps_apex_host_in_scope():
    # Regression: --subdomains broadens scope to *.host, but the apex host
    # itself must stay in scope (a wildcard does not match the bare apex),
    # otherwise the target gets scoped out and nothing is scanned.
    from panoptes.cli import _load_config, build_parser
    from panoptes.scope import Scope

    args = build_parser().parse_args(
        ["hunt", "https://example.com", "--i-am-authorized", "--subdomains"]
    )
    cfg = _load_config(args)
    assert "example.com" in cfg.scope.allow
    assert "*.example.com" in cfg.scope.allow
    scope = Scope(allow=cfg.scope.allow, authorized=True)
    assert scope.host_allowed("example.com")       # apex still reachable
    assert scope.host_allowed("api.example.com")   # subdomains reachable


def test_openapi_flag_without_value_enables_auto_discovery():
    from panoptes.cli import _load_config, build_parser

    # Bare --openapi (no value) means "auto-discover the spec on the target".
    args = build_parser().parse_args(
        ["hunt", "https://example.com", "--i-am-authorized", "--openapi"]
    )
    cfg = _load_config(args)
    assert cfg.openapi.path == "auto"


def test_openapi_flag_with_value_keeps_the_path():
    from panoptes.cli import _load_config, build_parser

    args = build_parser().parse_args(
        ["scan", "https://example.com", "--i-am-authorized",
         "--openapi", "https://example.com/openapi.json"]
    )
    cfg = _load_config(args)
    assert cfg.openapi.path == "https://example.com/openapi.json"

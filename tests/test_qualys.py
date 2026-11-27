from socagent.vuln.models import FindingStatus


def test_parses_hosts_follows_pagination_and_skips_info(qualys, qualys_calls):
    findings = list(qualys.fetch_findings())

    # 1 en la página 1 (Info descartado) + 2 + 1 en la página 2
    assert len(findings) == 4
    detection_calls = [c for c in qualys_calls if c.url.path.endswith("/vm/detection/")]
    assert len(detection_calls) == 2
    assert all(c.headers["X-Requested-With"] == "socagent" for c in qualys_calls)

    web = next(f for f in findings if f.asset.hostname == "web01.acme.local")
    assert web.finding_id == "qualys:1001:91001"
    assert web.tenant_id == "acme"
    assert web.cves == ["CVE-2099-0001", "CVE-2099-0002"]
    assert web.cvss_base == 9.8
    assert web.exploit_public is True
    assert web.asset.tags == ["Internet Facing"]
    assert web.solution.startswith("Actualizar")


def test_cvss_v2_with_vector_and_statuses(qualys):
    findings = list(qualys.fetch_findings())
    tls = [f for f in findings if f.scanner_vuln_id == "38001"]
    assert {f.cvss_base for f in tls} == {5.0}
    assert {f.status for f in tls} == {FindingStatus.ACTIVE, FindingStatus.FIXED}
    assert all(f.exploit_public is False for f in tls)


def test_kb_requested_once_for_all_qids(qualys, qualys_calls):
    list(qualys.fetch_findings())
    kb_calls = [c for c in qualys_calls if c.url.path.endswith("/knowledge_base/vuln/")]
    assert len(kb_calls) == 1
    assert b"ids=38001%2C91001" in kb_calls[0].content

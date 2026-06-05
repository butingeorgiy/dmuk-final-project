from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app import audit
from app.models import AuditLog
from app.services import audit_service

BASE = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
MARK = 4242

def _seed(
    db,
    n,
    *,
    action=audit.Action.LOGIN,
    user_id=MARK,
    ip="10.0.0.1",
    resource_type=audit.Resource.AUTH,
    resource_id=None,
    metadata=None,
    start=BASE,
    step_seconds=60,
):
    for i in range(n):
        db.add(
            AuditLog(
                timestamp=start + timedelta(seconds=i * step_seconds),
                action=action,
                user_id=user_id,
                ip=ip,
                resource_type=resource_type,
                resource_id=resource_id,
                extra_metadata=metadata,
            )
        )
    db.commit()

def _get(admin_client, **params):
    return admin_client.get("/api/v1/admin/audit", params=params).json()

def test_pagination_slice_and_total(admin_client, db):
    _seed(db, 25)
    p1 = _get(admin_client, user_id=MARK, page=1, page_size=20)
    assert p1["total"] == 25 and p1["page"] == 1 and p1["page_size"] == 20 and p1["pages"] == 2
    assert len(p1["items"]) == 20

    p2 = _get(admin_client, user_id=MARK, page=2, page_size=20)
    assert p2["page"] == 2 and len(p2["items"]) == 5

    t1 = datetime.fromisoformat(p1["items"][0]["timestamp"])
    t2 = datetime.fromisoformat(p2["items"][0]["timestamp"])
    assert t1 > t2

def test_page_size_selector_values(admin_client, db):
    _seed(db, 60)
    assert _get(admin_client, user_id=MARK, page_size=50)["page_size"] == 50
    assert len(_get(admin_client, user_id=MARK, page_size=50)["items"]) == 50
    assert len(_get(admin_client, user_id=MARK, page_size=100)["items"]) == 60

def test_page_clamped_to_last_page(admin_client, db):
    _seed(db, 5)
    r = _get(admin_client, user_id=MARK, page=99, page_size=20)
    assert r["page"] == 1 and r["pages"] == 1 and len(r["items"]) == 5

def test_filter_action(admin_client, db):
    _seed(db, 3, action=audit.Action.SHARE_CREATE)
    _seed(db, 2, action=audit.Action.SHARE_ACCESS)
    r = _get(admin_client, user_id=MARK, action=audit.Action.SHARE_CREATE)
    assert r["total"] == 3
    assert all(i["action"] == audit.Action.SHARE_CREATE for i in r["items"])

def test_filter_anonymous_vs_user(admin_client, db):
    _seed(db, 4, user_id=None, action=audit.Action.SHARE_ACCESS, ip="9.9.9.9")
    _seed(db, 2, user_id=MARK, action=audit.Action.SHARE_ACCESS, ip="9.9.9.9")

    anon = _get(admin_client, ip="9.9.9.9", anonymous="true")
    assert anon["total"] == 4 and all(i["user_id"] is None for i in anon["items"])

    byuser = _get(admin_client, ip="9.9.9.9", user_id=MARK)
    assert byuser["total"] == 2 and all(i["user_id"] == MARK for i in byuser["items"])

def test_filter_resource_type_vs_id(admin_client, db):
    _seed(db, 3, action=audit.Action.SHARE_ACCESS, resource_type="share_link", resource_id="5")
    _seed(db, 2, action=audit.Action.SHARE_ACCESS, resource_type="share_link", resource_id="6")
    _seed(db, 1, action=audit.Action.ITEM_DOWNLOAD, resource_type="file", resource_id="5")

    assert _get(admin_client, user_id=MARK, resource_type="share_link")["total"] == 5
    assert _get(admin_client, user_id=MARK, resource_id="5")["total"] == 4
    assert _get(admin_client, user_id=MARK, resource_type="share_link", resource_id="5")["total"] == 3

def test_filter_ip_contains(admin_client, db):
    _seed(db, 2, ip="10.0.0.1")
    _seed(db, 1, ip="10.0.0.2")
    _seed(db, 3, ip="192.168.1.1")
    assert _get(admin_client, user_id=MARK, ip="10.0.0")["total"] == 3

def test_filter_details_contains_case_insensitive(admin_client, db):
    _seed(db, 1, action=audit.Action.USER_CREATED, metadata={"email": "needle@example.com"})
    _seed(db, 1, action=audit.Action.SECRET_CREATE, metadata={"name": "haystack"})
    r = _get(admin_client, user_id=MARK, details="needle")
    assert r["total"] == 1 and "needle" in str(r["items"][0]["metadata"])
    assert _get(admin_client, user_id=MARK, details="NEEDLE")["total"] == 1

def test_filter_time_range(admin_client, db):
    _seed(db, 10, start=BASE, step_seconds=3600)
    t_from = (BASE + timedelta(hours=3)).isoformat()
    t_to = (BASE + timedelta(hours=6)).isoformat()
    r = _get(admin_client, user_id=MARK, time_from=t_from, time_to=t_to)
    assert r["total"] == 4

def test_combined_filters_apply_with_AND(admin_client, db):
    _seed(db, 3, action=audit.Action.SHARE_ACCESS, ip="7.7.7.7")
    _seed(db, 2, action=audit.Action.SHARE_ACCESS, ip="8.8.8.8")
    _seed(db, 4, action=audit.Action.LOGIN, ip="7.7.7.7")
    r = _get(admin_client, user_id=MARK, action=audit.Action.SHARE_ACCESS, ip="7.7.7.7")
    assert r["total"] == 3

def test_invalid_params_fall_back_to_defaults(admin_client, db):
    _seed(db, 5)
    r = _get(admin_client, user_id=MARK, page=0, page_size=999, time_from="not-a-date")
    assert r["page"] == 1
    assert r["page_size"] == 20
    assert r["total"] == 5

def test_options_endpoint_derived(admin_client, db):
    _seed(db, 1, action="custom_action_xyz", resource_type="custom_type_xyz")
    r = admin_client.get("/api/v1/admin/audit/options").json()
    assert "login" in r["actions"] and "auth" in r["resource_types"]
    assert "custom_action_xyz" in r["actions"]
    assert "custom_type_xyz" in r["resource_types"]

def test_param_helpers():
    assert audit_service.parse_datetime(None) is None
    assert audit_service.parse_datetime("nope") is None
    assert audit_service.parse_datetime("2026-01-01T00:00").tzinfo is not None
    dt = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert audit_service.parse_datetime(dt) == dt
    assert audit_service.clamp_page(0) == 1
    assert audit_service.clamp_page("x") == 1
    assert audit_service.clamp_page(3) == 3
    assert audit_service.clamp_page_size(999) == 20
    assert audit_service.clamp_page_size(50) == 50
    assert audit_service.safe_int("x", 7) == 7

def test_audit_query_requires_admin(user_client):
    assert user_client.get("/api/v1/admin/audit").status_code == 403
    assert user_client.get("/api/v1/admin/audit/options").status_code == 403

def test_no_route_can_mutate_audit_records():
    from app.main import app

    mutating = {"POST", "PUT", "PATCH", "DELETE"}
    offending = [
        (getattr(r, "path", ""), sorted(getattr(r, "methods", set()) or set()))
        for r in app.routes
        if "audit" in getattr(r, "path", "") and (getattr(r, "methods", set()) or set()) & mutating
    ]
    assert offending == [], f"Audit log must be immutable; mutating routes found: {offending}"

def test_audit_endpoints_reject_mutating_methods(admin_client):
    for method in ("delete", "post", "put", "patch"):
        resp = getattr(admin_client, method)("/api/v1/admin/audit")
        assert resp.status_code == 405

def test_web_audit_page_renders_rows(admin_client, db):
    _seed(db, 3, action=audit.Action.SHARE_ACCESS)
    r = admin_client.get("/admin/audit")
    assert r.status_code == 200
    assert "Audit log" in r.text and "Filters" in r.text
    assert audit.Action.SHARE_ACCESS in r.text

def test_web_audit_empty_state_and_filters_preserved(admin_client, db):
    _seed(db, 2, ip="5.5.5.5")
    r = admin_client.get("/admin/audit", params={"ip": "no-such-ip-zzz"})
    assert r.status_code == 200
    assert "No audit entries match these filters." in r.text
    assert 'value="no-such-ip-zzz"' in r.text

def test_web_audit_pagination_links_preserve_filter(admin_client, db):
    _seed(db, 25)
    r = admin_client.get("/admin/audit", params={"user_id": MARK, "page_size": 20})
    assert r.status_code == 200
    assert "of 25" in r.text
    assert "page=2" in r.text and "user_id=4242" in r.text

def test_web_admin_links_to_audit(admin_client):
    r = admin_client.get("/admin")
    assert r.status_code == 200
    assert "/admin/audit" in r.text and "Audit log" in r.text

def test_web_audit_requires_admin(user_client):
    r = user_client.get("/admin/audit", follow_redirects=False)
    assert r.status_code == 303

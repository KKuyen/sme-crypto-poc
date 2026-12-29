package sme.document

import data.sme.version

# Luật cho phép trên đối tượng: cùng tenant VÀ (chủ sở hữu hoặc manager).
default allow := false

same_tenant if {
	input.subject.tenant != null
	input.subject.tenant == input.resource.tenant
}

owner if input.subject.sub == input.resource.owner

role(r) if r in input.subject.roles

# null là truthy trong Rego nên phải kiểm kiểu, không viết `not input.subject.actor`.
delegated if is_string(input.subject.actor)

via_approval if {
	input.subject.actor == "approval-api"
	"doc:update-state" in input.subject.scope
}

allow if {
	input.action in {"read", "update", "read_pii"}
	same_tenant
	not delegated
	owner
}

allow if {
	input.action in {"read", "update", "read_pii"}
	same_tenant
	not delegated
	role("manager")
}

allow if {
	input.action == "create"
	same_tenant
	not delegated
	owner
	some r in {"user", "manager"}
	role(r)
}

allow if {
	input.action == "delete"
	same_tenant
	not delegated
	owner
	input.resource.state == "Draft"
}

allow if {
	input.action == "read_file"
	same_tenant
	not delegated
	owner
}

allow if {
	input.action == "read_file"
	same_tenant
	not delegated
	role("manager")
}

# Admin xem thông tin chung để mở lại tài liệu, không xem được tệp và PII.
allow if {
	input.action == "read"
	same_tenant
	not delegated
	role("admin")
	input.resource.state in {"Approved", "Rejected"}
}

# Partner chỉ đọc tài liệu đã duyệt, không đọc PII.
allow if {
	input.action in {"read", "read_file"}
	same_tenant
	not delegated
	role("partner")
	input.resource.state == "Approved"
}

# Các thao tác ủy quyền: xét cả người dùng lẫn actor trong claim act.
allow if {
	input.action == "read_meta"
	same_tenant
	via_approval
}

allow if {
	input.action == "set_state:Submitted"
	same_tenant
	via_approval
	owner
}

allow if {
	input.action in {"set_state:Approved", "set_state:Rejected"}
	same_tenant
	via_approval
	role("manager")
	not owner
}

# Không xét acr ở đây: Keycloak đặt lại acr=pwd khi đổi token, nên step-up được kiểm trên
# token gốc của người dùng tại Approval API (approval.rego, action "reopen").
allow if {
	input.action == "set_state:Draft"
	same_tenant
	via_approval
	role("admin")
}

reasons contains "khác tenant" if not same_tenant

reasons contains "không đủ quyền với đối tượng" if {
	same_tenant
	not allow
}

decision := {"allow": allow, "reasons": [r | some r in reasons], "policy_version": version}

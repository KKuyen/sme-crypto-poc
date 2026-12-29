package sme.approval

import data.sme.version

default allow := false

same_tenant if {
	input.subject.tenant != null
	input.subject.tenant == input.resource.tenant
}

owner if input.subject.sub == input.resource.owner

role(r) if r in input.subject.roles

allow if {
	input.action == "submit"
	same_tenant
	owner
}

# Tách nhiệm vụ: manager không tự duyệt tài liệu của mình.
allow if {
	input.action in {"approve", "reject"}
	same_tenant
	role("manager")
	not owner
	input.resource.state == "Submitted"
}

allow if {
	input.action == "reopen"
	same_tenant
	role("admin")
	input.subject.acr == "mfa"
}

reasons contains "khác tenant" if not same_tenant

reasons contains "vai trò hoặc trạng thái không cho phép" if {
	same_tenant
	not allow
}

decision := {"allow": allow, "reasons": [r | some r in reasons], "policy_version": version}

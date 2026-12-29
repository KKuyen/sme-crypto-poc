package system.authz

# Bảo vệ chính OPA: chỉ được hỏi quyết định, không ai sửa policy qua API.
# Cert client bắt buộc (--authentication=tls) nên chỉ workload có cert nội bộ tới được đây.
default allow := false

allow if {
	input.method == "POST"
	input.path[0] == "v1"
	input.path[1] == "data"
	input.path[2] == "sme"
}

"""Sinh hai sơ đồ của báo cáo dạng SVG: python docs/diagrams/build.py (ghi vào docs/diagrams/)."""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
INK, SUB, LINE = "#16202c", "#4a5560", "#4a5560"
KIND = {"who": ("#e1ebf7", "#1f5fbf"), "what": ("#fafaf8", "#1a2433"), "where": ("#fbe9df", "#b5521a")}
FONT = "Inter, 'Helvetica Neue', Arial, sans-serif"


class Svg:
    def __init__(self, w, h):
        self.w, self.h, self.o = w, h, []

    def zone(self, x, y, w, h, label):
        self.o.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="#eef0ec" stroke="#8a9399" stroke-dasharray="5 4"/>'
                      f'<text x="{x + 14}" y="{y + 24}" font-size="15" font-weight="600" fill="{SUB}">{label}</text>')

    def box(self, x, y, w, h, title, subs=(), kind="what"):
        fill, stroke = KIND[kind]
        self.o.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>')
        n = len(subs)
        ty = y + h / 2 + 6 - n * 9.5
        self.o.append(f'<text x="{x + w / 2}" y="{ty}" text-anchor="middle" font-size="17" font-weight="700" fill="{INK}">{title}</text>')
        for i, s in enumerate(subs):
            self.o.append(f'<text x="{x + w / 2}" y="{ty + 20 + i * 18}" text-anchor="middle" font-size="14" fill="{SUB}">{s}</text>')

    def edge(self, pts, dash=False, arrow=True):
        d = "M" + " L".join(f"{x} {y}" for x, y in pts)
        self.o.append(f'<path d="{d}" fill="none" stroke="{LINE}" stroke-width="1.6"'
                      f'{" stroke-dasharray=\'6 4\'" if dash else ""}{" marker-end=\'url(#a)\'" if arrow else ""}/>')

    def badge(self, x, y, text, w=None):
        w = w or 12 + 8 * len(text)
        self.o.append(f'<rect x="{x - w / 2}" y="{y - 11}" width="{w}" height="22" rx="11" fill="#ffffff" stroke="{LINE}"/>'
                      f'<text x="{x}" y="{y + 4.5}" text-anchor="middle" font-size="13" font-weight="700" fill="{INK}">{text}</text>')

    def text(self, x, y, s, size=13.5, bold=False, anchor="start", fill=SUB):
        self.o.append(f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}"{" font-weight=\'700\'" if bold else ""} fill="{fill}">{s}</text>')

    def save(self, name):
        head = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" width="{self.w}" height="{self.h}" font-family="{FONT}">'
                f'<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse">'
                f'<path d="M0 0 L10 5 L0 10 z" fill="{LINE}"/></marker></defs><rect width="{self.w}" height="{self.h}" fill="#ffffff"/>')
        with open(os.path.join(HERE, name), "w", encoding="utf-8") as f:
            f.write(head + "".join(self.o) + "</svg>\n")


def dataflow():
    s = Svg(1270, 690)
    s.zone(250, 20, 320, 550, "Biên (sau TB1)")
    s.zone(630, 20, 280, 550, "Dịch vụ, mTLS (sau TB2)")
    s.zone(970, 20, 280, 550, "Dữ liệu và khóa (sau TB3)")
    s.box(20, 200, 190, 80, "Người dùng", ["trình duyệt"], "who")
    s.box(20, 330, 190, 80, "Đối tác", ["gửi webhook"], "who")
    s.box(300, 70, 220, 80, "Keycloak", ["IdP, đổi token (STS)"])
    s.box(300, 200, 220, 80, "Portal", ["giữ token phía máy chủ"])
    s.box(300, 330, 220, 80, "Kong", ["PEP biên: chữ ký, hạn, tốc độ"])
    s.box(650, 70, 240, 80, "Approval API", ["kiểm acr=mfa, gọi thay"])
    s.box(650, 200, 240, 80, "Document API", ["kiểm token, chủ, tenant"])
    s.box(650, 330, 240, 80, "OPA", ["PDP: cho phép hay từ chối"])
    s.box(650, 460, 240, 80, "Webhook receiver", ["HMAC, timestamp, nonce"])
    s.box(990, 70, 240, 80, "PostgreSQL", ["RLS theo tenant, bản mã"], "where")
    s.box(990, 200, 240, 80, "Vault", ["KEK, CA nội bộ, khóa HMAC"], "where")
    s.box(990, 460, 240, 80, "Audit log", ["chuỗi băm, 5 luật cảnh báo"], "where")
    s.edge([(115, 200), (115, 95), (300, 95)]); s.badge(190, 95, "F1 F5")
    s.edge([(210, 240), (300, 240)]); s.badge(255, 240, "F2")
    s.edge([(410, 200), (410, 150)]); s.badge(410, 175, "F1")
    s.edge([(410, 280), (410, 330)]); s.badge(410, 305, "F2")
    s.edge([(210, 370), (300, 370)]); s.badge(255, 370, "F6")
    s.edge([(520, 130), (545, 130), (545, 350), (520, 350)], dash=True); s.badge(545, 240, "F0 F9")
    s.edge([(520, 385), (600, 385)], arrow=False)
    s.edge([(600, 130), (600, 500)], arrow=False)
    s.edge([(600, 130), (650, 130)]); s.edge([(600, 240), (650, 240)]); s.edge([(600, 500), (650, 500)])
    s.badge(600, 310, "F3"); s.badge(600, 455, "F6")
    s.edge([(650, 95), (520, 95)]); s.badge(585, 95, "F4")
    s.edge([(770, 150), (770, 200)]); s.badge(770, 175, "F4")
    s.edge([(770, 280), (770, 330)]); s.badge(770, 305, "F3")
    s.edge([(890, 220), (940, 220), (940, 110), (990, 110)]); s.badge(940, 165, "F7")
    s.edge([(890, 255), (990, 255)]); s.badge(952, 255, "F7")
    s.edge([(1110, 280), (1110, 370), (912, 370)], dash=True); s.badge(1020, 370, "F0 F9")
    s.edge([(910, 500), (990, 500)]); s.badge(950, 500, "F8")
    rows = [["F0 Khởi tạo khóa, chứng thư", "F1 Đăng nhập (PKCE)", "F2 Gọi API qua Kong", "F3 Gateway → dịch vụ → OPA", "F4 Gọi thay người dùng"],
            ["F5 Thao tác quản trị (OTP)", "F6 Webhook đối tác", "F7 Dữ liệu và khóa", "F8 Audit, cảnh báo", "F9 Xoay khóa, chứng thư"]]
    for r, row in enumerate(rows):
        for c, t in enumerate(row):
            s.text(20 + c * 250, 606 + r * 26, t[:2], 14, True, fill=INK)
            s.text(46 + c * 250, 606 + r * 26, t[3:], 14)
    s.text(20, 668, "Nét liền: luồng dữ liệu của yêu cầu. Nét đứt: luồng điều khiển (khóa công khai JWKS, chứng thư, AppRole). "
                    "F8 đi từ mọi dịch vụ, kể cả Kong và Vault.", 13)
    s.save("dataflow.svg")


def keys():
    s = Svg(1270, 560)
    s.zone(20, 20, 870, 150, "Vault: gốc tin cậy của khóa (unseal key nằm trên volume riêng, chỉ chấp nhận trong lab)")
    s.zone(930, 20, 320, 150, "Keycloak")
    s.box(60, 62, 240, 90, "KEK pii-kek", ["AES-256-GCM, transit", "không rời Vault, có phiên bản"], "where")
    s.box(400, 62, 240, 90, "CA nội bộ", ["Vault PKI, ECDSA P-256", "khóa CA không rời Vault"], "where")
    s.box(680, 62, 190, 90, "Khóa HMAC", ["256 bit, Vault KV", "mỗi đối tác một khóa"], "where")
    s.box(960, 62, 260, 90, "Khóa ký JWT", ["ES256 (ECDSA P-256), có kid", "công khai qua JWKS"], "where")
    for i, t in enumerate("ABC"):
        s.box(20 + i * 120, 240, 110, 80, f"DEK {t}", ["AES-256"])
    s.box(400, 240, 240, 80, "Chứng thư workload", ["P-256, 24 giờ, SAN = tên dịch vụ"], "who")
    s.box(680, 240, 190, 80, "Chữ ký webhook", ["HMAC-SHA-256, ±300 s"])
    s.box(960, 240, 260, 80, "Access token", ["JWS ES256, sống 300 giây"], "who")
    s.box(20, 400, 350, 90, "PII và tệp của từng tenant", ["AES-256-GCM, nonce ngẫu nhiên 96 bit", "AAD = tenant | doc_id | key_version"])
    s.box(400, 400, 240, 90, "Kênh mTLS nội bộ", ["TLS 1.3, hai chiều", "SAN thuộc danh sách cho phép"])
    s.box(760, 400, 460, 90, "Token đổi (ủy quyền)", ["aud = document-api, scope hẹp, act, sống 120 giây", "cnf.x5t#S256 = dấu vân tay chứng thư của Approval API"], "who")
    s.edge([(180, 152), (180, 205)], arrow=False); s.edge([(75, 205), (315, 205)], arrow=False)
    for x in (75, 195, 315):
        s.edge([(x, 205), (x, 240)])
        s.edge([(x, 320), (x, 400)])
    s.text(190, 190, "bọc DEK, mỗi tenant một khóa")
    s.text(205, 365, "mã hóa dữ liệu")
    s.edge([(520, 152), (520, 240)]); s.text(530, 200, "ký, cấp qua AppRole")
    s.edge([(480, 320), (480, 400)]); s.text(402, 365, "xác thực")
    s.edge([(775, 152), (775, 240)]); s.text(785, 200, "tính")
    s.edge([(1090, 152), (1090, 240)]); s.text(1100, 200, "ký")
    s.edge([(1090, 320), (1090, 400)]); s.text(1100, 365, "đổi theo RFC 8693")
    s.edge([(600, 320), (600, 360), (850, 360), (850, 400)]); s.text(660, 352, "gắn token với chứng thư")
    s.text(20, 525, "Xoay vòng:", 13.5, True, fill=INK)
    s.text(104, 525, "KEK: rotate rồi rewrap 3 DEK, dữ liệu không mã hóa lại · khóa ký: công bố trước trong JWKS, chồng lấn rồi gỡ · "
                    "chứng thư: tự gia hạn ở 2/3 thời hạn")
    s.text(104, 546, "DEK: tạo key_version mới, bản ghi cũ giữ phiên bản cũ · khóa HMAC: thay thủ công, phối hợp với đối tác. "
                    "DEK chỉ lưu ở dạng đã bọc trong PostgreSQL.")
    s.save("keys.svg")


if __name__ == "__main__":
    dataflow()
    keys()

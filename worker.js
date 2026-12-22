// ============================================================================
// VNPT - He thong quan ly chi tra hoa hong kenh diem uy quyen
// Cloudflare Worker ket noi CSDL Cloudflare D1 (binding: DB)
// Bien moi truong (Secret): AUTH_SECRET - khoa bi mat ky token dang nhap
// ============================================================================

const TOKEN_TTL_SECONDS = 12 * 60 * 60; // Token dang nhap co hieu luc 12 gio
const PWCHANGE_TTL_SECONDS = 15 * 60; // Token doi mat khau lan dau: 15 phut, chi dung cho /api/change-password
const DEFAULT_PASSWORD = "Vnpt@2026"; // Mat khau mac dinh khi tao tai khoan (sync/import/reset)

// ---------------------------------------------------------------------------
// Cong cu ma hoa
// ---------------------------------------------------------------------------
function b64urlEncodeBytes(bytes) {
  let bin = "";
  bytes.forEach((b) => (bin += String.fromCharCode(b)));
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlEncodeText(text) {
  return b64urlEncodeBytes(new TextEncoder().encode(text));
}
function b64urlDecodeText(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}
async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function hashPassword(password, salt) {
  return sha256Hex(salt + ":" + password);
}
function randomSalt() {
  const a = new Uint8Array(12);
  crypto.getRandomValues(a);
  return [...a].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function getSecret(env) {
  return env.AUTH_SECRET || "vnpt-secret-mac-dinh-hay-dat-secret-rieng";
}
async function signToken(env, payload) {
  const header = b64urlEncodeText(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = b64urlEncodeText(JSON.stringify(payload));
  const data = header + "." + body;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(getSecret(env)),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  return data + "." + b64urlEncodeBytes(new Uint8Array(sig));
}
async function verifyToken(env, token) {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const data = parts[0] + "." + parts[1];
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(getSecret(env)),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
    if (b64urlEncodeBytes(new Uint8Array(sig)) !== parts[2]) return null;
    const payload = JSON.parse(b64urlDecodeText(parts[1]));
    if (!payload.exp || payload.exp * 1000 < Date.now()) return null;
    return payload;
  } catch (e) {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Cong cu HTTP
// ---------------------------------------------------------------------------
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
    },
  });
}
function err(message, status = 400) {
  return json({ ok: false, error: message }, status);
}
async function readBody(request) {
  try {
    return await request.json();
  } catch (e) {
    return {};
  }
}
async function requireAuth(request, env) {
  const h = request.headers.get("Authorization") || "";
  const m = h.match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const payload = await verifyToken(env, m[1]);
  if (!payload) return null;
  if (payload.pwchange === 1) return null; // token doi mat khau chi dung cho /api/change-password, khong vao he thong
  const user = await env.DB.prepare(
    "SELECT id, ma_kenh, ho_ten, username, role, so_eload, so_vi, ma_hrm, ma_nhan_vien, ten_nhan_vien, sdt_nhan_vien, chuc_danh, don_vi_id, loai_kenh, can_import, can_duyet_khoso, modules, lat, lng, active FROM nguoi_dung WHERE id = ?"
  )
    .bind(payload.sub)
    .first();
  if (!user || !user.active) return null;
  return user;
}
function publicUser(u) {
  return {
    id: u.id,
    ma_kenh: u.ma_kenh || "",
    ho_ten: u.ho_ten,
    username: u.username,
    role: u.role,
    so_eload: u.so_eload || "",
    so_vi: u.so_vi || "",
    ten_nhan_vien: u.ten_nhan_vien || "",
    sdt_nhan_vien: u.sdt_nhan_vien || "",
    ma_hrm: u.ma_hrm || "",
    ma_nhan_vien: u.ma_nhan_vien || "",
    chuc_danh: u.chuc_danh || "",
    don_vi_id: u.don_vi_id ?? null,
    don_vi_ten: u.don_vi_ten || "",
    leader_id: u.leader_id ?? null,
    leader_ten: u.leader_ten || "",
    loai_kenh: u.loai_kenh || "",
    mien_cham_soc: !!u.mien_cham_soc,
    can_import: !!u.can_import,
    can_duyet_khoso: !!u.can_duyet_khoso,
    modules: parseModules(u.modules),
    lat: u.lat ?? null,
    lng: u.lng ?? null,
  };
}
// Bo sung ten don vi (don_vi_ten) vao doi tuong user — requireAuth/login/
// change-password chi SELECT bang nguoi_dung nen khong co san ten don vi.
async function withUnitName(env, u) {
  if (!u || !u.don_vi_id) return u;
  try {
    const d = await env.DB.prepare("SELECT ten_don_vi FROM don_vi WHERE id = ?").bind(u.don_vi_id).first();
    if (d) u.don_vi_ten = d.ten_don_vi;
  } catch (e) { /* bo qua khi chua co bang don vi */ }
  return u;
}
// Tu dong bo sung 2 cot nhan vien quan ly neu CSDL cu chua co (nang cap tai cho).
async function ensureUserColumns(env) {
  try {
    const res = await env.DB.prepare("PRAGMA table_info(nguoi_dung)").all();
    const cols = new Set((res.results || []).map((r) => r.name));
    if (!cols.has("ten_nhan_vien")) await env.DB.prepare("ALTER TABLE nguoi_dung ADD COLUMN ten_nhan_vien TEXT").run();
    if (!cols.has("sdt_nhan_vien")) await env.DB.prepare("ALTER TABLE nguoi_dung ADD COLUMN sdt_nhan_vien TEXT").run();
    if (!cols.has("ma_hrm")) await env.DB.prepare("ALTER TABLE nguoi_dung ADD COLUMN ma_hrm TEXT").run();
    if (!cols.has("don_vi_id")) await env.DB.prepare("ALTER TABLE nguoi_dung ADD COLUMN don_vi_id INTEGER").run();
    if (!cols.has("modules")) await env.DB.prepare("ALTER TABLE nguoi_dung ADD COLUMN modules TEXT").run();
    if (!cols.has("lat")) await env.DB.prepare("ALTER TABLE nguoi_dung ADD COLUMN lat REAL").run();
    if (!cols.has("lng")) await env.DB.prepare("ALTER TABLE nguoi_dung ADD COLUMN lng REAL").run();
    if (!cols.has("leader_id")) await env.DB.prepare("ALTER TABLE nguoi_dung ADD COLUMN leader_id INTEGER").run();
    if (!cols.has("loai_kenh")) await env.DB.prepare("ALTER TABLE nguoi_dung ADD COLUMN loai_kenh TEXT").run();
    if (!cols.has("ma_nhan_vien")) await env.DB.prepare("ALTER TABLE nguoi_dung ADD COLUMN ma_nhan_vien TEXT").run();
    if (!cols.has("chuc_danh")) await env.DB.prepare("ALTER TABLE nguoi_dung ADD COLUMN chuc_danh TEXT").run();
    if (!cols.has("mien_cham_soc")) await env.DB.prepare("ALTER TABLE nguoi_dung ADD COLUMN mien_cham_soc INTEGER NOT NULL DEFAULT 0").run();
    if (!cols.has("can_duyet_khoso")) await env.DB.prepare("ALTER TABLE nguoi_dung ADD COLUMN can_duyet_khoso INTEGER NOT NULL DEFAULT 0").run();
  } catch (e) { /* bo qua neu bang chua ton tai */ }
}
function saigonNow() {
  const d = new Date(Date.now() + 7 * 3600 * 1000);
  return d.toISOString().replace("T", " ").slice(0, 19);
}
async function ensureLoginLog(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS dang_nhap_log (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, username TEXT, ho_ten TEXT, thoi_gian TEXT)"
  ).run();
}
function toNumber(v) {
  if (v === null || v === undefined || v === "") return 0;
  if (typeof v === "number") return v;
  const n = parseFloat(String(v).replace(/[^\d.,-]/g, "").replace(/\./g, "").replace(",", "."));
  return isNaN(n) ? 0 : n;
}
function toText(v) {
  if (v === null || v === undefined) return "";
  return String(v).trim();
}

// ---- Phan quyen su dung module ----
// modules luu dang JSON trong cot nguoi_dung.modules. NULL = chua thiet lap
// rieng -> giu quyen cu theo vai tro (khong khoa gi them). Admin luon duoc
// phep dung moi module bat ke modules ghi gi.
const MODULE_KEYS = ["dashboard", "salesdash", "mobiledash", "ptmdash", "units", "users", "import", "config", "reports", "packages", "loginstats", "settings", "care", "channelmap", "staff", "policy", "gsheet", "khoso", "thuvien"];

// Chuan hoa loai kenh ban: nhan ma (DUQ/DBL/GARA/DDV) hoac ten day du
// (khong phan biet hoa/thuong, khong dau). Chuan hoa ve dang khong dau
// truoc khi so sanh de "đbl"/"điểm ủy quyền bán đa dịch vụ" deu nhan ra.
// Kiem tra DDV truoc DUQ vi ten day du cua DDV co chua cum "uy quyen".
// Tra ve "" neu khong nhan ra.
function normLoaiKenh(v) {
  const s = String(v || "").trim().toUpperCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/Đ/g, "D");
  if (["DUQ", "DBL", "GARA", "DDV"].includes(s)) return s;
  if (s.includes("DDV") || s.includes("DA DICH VU")) return "DDV";
  if (s.includes("DBL") || s.includes("BAN LE")) return "DBL";
  if (s.includes("GARA")) return "GARA";
  if (s.includes("DUQ") || s.includes("UY QUYEN") || s.includes("PHAP NHAN")) return "DUQ";
  return "";
}
const DEFAULT_MODULES = ["dashboard", "reports", "packages", "settings", "policy", "thuvien"];
// Lanh dao don vi mac dinh them module Cham soc diem ban
const LEADER_MODULES = [...DEFAULT_MODULES, "care"];
// Danh sach chuc danh trong module Quan ly nguoi dung (nhan su noi bo)
const CHUC_DANH_LIST = ["Lãnh đạo đơn vị", "Chuyên viên", "Nhân viên kinh doanh", "Quản trị viên"];
// Chuc danh + co SubAdmin -> role he thong
function staffRoleFrom(chucDanh, isSubAdmin) {
  if (isSubAdmin) return "subadmin";
  const cd = String(chucDanh || "").trim();
  if (cd === "Quản trị viên") return "admin";
  if (cd === "Lãnh đạo đơn vị") return "leader";
  return "staff"; // Chuyên viên / Nhân viên kinh doanh: chi xem so lieu cua chinh minh
}
// Module mac dinh khi tao tai khoan nhan su (admin khong tich tay)
function defaultModulesForRole(role) {
  if (role === "admin") return null;
  if (role === "leader") return JSON.stringify(LEADER_MODULES);
  return JSON.stringify(DEFAULT_MODULES);
}
function parseModules(v) {
  if (!v) return null;
  try {
    const arr = JSON.parse(v);
    if (!Array.isArray(arr)) return null;
    return arr.filter((k) => MODULE_KEYS.includes(k));
  } catch (e) { return null; }
}
function hasModule(meUser, key) {
  if (!meUser || meUser.role === "admin" || meUser.role === "subadmin") return true;
  const mods = parseModules(meUser.modules);
  if (!mods) return true;
  return mods.includes(key);
}
// Module duoc cap RIENG cho user (danh sach modules khac NULL va co key):
// dung de mo quyen that khi admin tich module cho nhan su (17/11). Tai khoan
// diem ban (role user) khong bao gio duoc cap quyen quan tri bang cach nay.
function hasModuleExplicit(meUser, key) {
  if (!meUser || meUser.role === "user") return false;
  const mods = parseModules(meUser.modules);
  if (!mods) return false;
  return mods.includes(key);
}
// Quyen dung module Cham soc diem ban: admin/subadmin (du quyen nhu admin);
// Lanh dao don vi (kem quyen module "care"; chua thiet lap rieng thi duoc
// dung); nhan su khac chi khi duoc admin tich rieng module "care" (17/11).
function canUseCare(meUser) {
  if (!meUser) return false;
  if (meUser.role === "admin" || meUser.role === "subadmin") return true;
  if (meUser.role === "leader") return hasModule(meUser, "care");
  return hasModuleExplicit(meUser, "care");
}
// Khoang cach (met) giua 2 toa do WGS84 theo cong thuc haversine
function haversineM(lat1, lng1, lat2, lng2) {
  const R = 6371000;
  const p1 = lat1 * Math.PI / 180, p2 = lat2 * Math.PI / 180;
  const dPhi = (lat2 - lat1) * Math.PI / 180;
  const dLam = (lng2 - lng1) * Math.PI / 180;
  const a = Math.sin(dPhi / 2) ** 2 + Math.cos(p1) * Math.cos(p2) * Math.sin(dLam / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(a));
}
// Parse 1 toa do: tra {val, error}; rong -> null (khong khai bao)
function parseCoordField(v, min, max) {
  if (v === null || v === undefined || v === "") return { val: null, error: null };
  const n = Number(v);
  if (!isFinite(n) || n < min || n > max) return { val: null, error: "toa do khong hop le" };
  return { val: n, error: null };
}
// Cau lenh CTE lay cay don vi (don vi goc + moi don vi truc thuoc qua parent_id)
function unitSubtreeCTE() {
  return "WITH RECURSIVE subtree(id) AS (SELECT ? UNION ALL SELECT d.id FROM don_vi d JOIN subtree s ON d.parent_id = s.id)";
}

// ---------------------------------------------------------------------------
// Loai du lieu dau vao: 2 loai mac dinh (HHBG, BCKH) + cac loai admin tu tao.
// Moi loai duoc luu trong bang loai_du_lieu tren D1 (so dang ky), gom:
// - columns: danh sach cot [{key, label, type}] type: text | money | date
// - cac cot "vai tro" de bao cao va phan quyen: money_col (so tien chi tra),
//   time_col (thoi gian loc bao cao), eload_col / vi_col (map voi bang
//   nguoi_dung qua so_eload / so_vi), sub_col, pkg_col, trans_col,
//   status_col, reason_col.
// ---------------------------------------------------------------------------
const BUILTIN_TYPES = [
  {
    code: "HHBG", name: "Chi trả hoa hồng bán gói", prefix: "HHBG", fmt: "MMYYYY", builtin: 1,
    columns: [
      { key: "ten_eload", label: "Tên Eload", type: "text" },
      { key: "so_eload", label: "Số Eload", type: "text" },
      { key: "so_vi", label: "Số Ví", type: "text" },
      { key: "so_thue_bao", label: "Số thuê bao", type: "text" },
      { key: "loai_thue_bao", label: "Loại thuê bao", type: "text" },
      { key: "chu_ky_chi_tra", label: "Chu kỳ chi trả", type: "text" },
      { key: "ten_goi", label: "Tên gói cước", type: "text" },
      { key: "gia_goi", label: "Giá gói cước", type: "money" },
      { key: "thoi_gian_giao_dich", label: "Thời gian giao dịch", type: "date" },
      { key: "trans_id", label: "Trans ID", type: "text" },
      { key: "kenh_thuc_hien", label: "Kênh thực hiện", type: "text" },
      { key: "thu_lao", label: "Thù lao chi trả", type: "money" },
      { key: "ma_giao_dich", label: "Mã giao dịch", type: "text" },
      { key: "thoi_gian_chi_tra", label: "Thời gian chi trả", type: "date" },
      { key: "trang_thai", label: "Trạng thái chi trả", type: "text" },
      { key: "nguyen_nhan_loi", label: "Nguyên nhân lỗi", type: "text" },
    ],
    money_col: "thu_lao", time_col: "thoi_gian_chi_tra", time_fallback_col: "thoi_gian_giao_dich",
    eload_col: "so_eload", vi_col: "so_vi", sub_col: "so_thue_bao", pkg_col: "ten_goi",
    trans_col: "ma_giao_dich", status_col: "trang_thai", reason_col: "nguyen_nhan_loi",
    key_col: "", kenh_col: "",
  },
  {
    code: "BCKH", name: "Chi trả tiền BCKH", prefix: "BCKH", fmt: "MMYY", builtin: 1,
    columns: [
      { key: "ma_gd", label: "Mã GD", type: "text" },
      { key: "ma_gd_doi_tac", label: "Mã GD đối tác", type: "text" },
      { key: "ma_gd_eu", label: "Mã GD EU", type: "text" },
      { key: "thoi_gian_giao_dich", label: "Thời gian giao dịch", type: "date" },
      { key: "loai_hoa_hong", label: "Loại hoa hồng", type: "text" },
      { key: "don_vi_chi_tra", label: "Đơn vị chi trả", type: "text" },
      { key: "so_vi", label: "Số ví", type: "text" },
      { key: "vtt", label: "VTT", type: "text" },
      { key: "ttkd", label: "TTKD", type: "text" },
      { key: "loai_vi", label: "Loại ví", type: "text" },
      { key: "ho_ten", label: "Họ tên", type: "text" },
      { key: "ma_hrm_sdt_smcs", label: "Mã HRM/SĐT SMCS", type: "text" },
      { key: "ma_kenh", label: "Mã kênh", type: "text" },
      { key: "ma_hd", label: "Mã HĐ", type: "text" },
      { key: "so_tien", label: "Số tiền", type: "money" },
      { key: "mo_ta", label: "Mô tả", type: "text" },
      { key: "mo_ta_loi", label: "Mô tả lỗi", type: "text" },
      { key: "trang_thai_gd", label: "Trạng thái GD", type: "text" },
    ],
    money_col: "so_tien", time_col: "thoi_gian_giao_dich", time_fallback_col: "",
    eload_col: "", vi_col: "so_vi", sub_col: "", pkg_col: "",
    trans_col: "ma_gd", status_col: "trang_thai_gd", reason_col: "mo_ta_loi",
    // Cot khoa nghiep vu: chi dung lam can cu map bao cao (doi chieu voi
    // ma_hrm / sdt_nhan_vien cua user), KHONG lam PRIMARY KEY — bang thang
    // van dung id tu tang de import du het cac dong ke ca khi khoa trung nhau.
    key_col: "ma_hrm_sdt_smcs",
    // Cot Ma kenh: map bao cao theo ma_kenh cua user (dinh danh diem ban on
    // dinh nhat, co san ca o tai khoan cu chua co so_vi/ma_hrm).
    kenh_col: "ma_kenh",
  },
];

// Dinh dang cu cua cac loai du lieu, de bao cao van doc duoc bang thang cu sau
// khi dinh nghia loai doi sang mau moi (VD: BCKH doi sang 18 truong moi thang
// 10/2026, cac bang BCKH thang cu van theo 9 truong cu). Khi truy van 1 bang
// theo dinh nghia moi that bai (thieu cot), bao cao thu lai theo dinh dang cu;
// chi bo qua bang khi ca hai dinh dang deu khong doc duoc. Khong sua du lieu.
const LEGACY_SCHEMAS = {
  BCKH: {
    money_col: "hoa_hong_bckh", time_col: "thoi_gian_chi_tra", time_fallback_col: "",
    eload_col: "so_eload", vi_col: "", sub_col: "so_thue_bao", pkg_col: "",
    trans_col: "ma_giao_dich", status_col: "trang_thai", reason_col: "nguyen_nhan_loi", key_col: "", kenh_col: "",
  },
};

// Mau 47 cot TNTTTB (22/12/2026, anh Tuan): dung thu tu file goc
// "Danh sach don hang" (sheet DanhSach). Key cua 15 cot cu giu nguyen
// (ma_don_hang, loai_don, nhom_san_pham, san_pham, sdt_mua, loai_sim,
// ma_ctv_dai_ly, ten_ctv_dai_ly, vai_tro, sdt_kenh_ban, gia_tien_vnd,
// ngay_tao_dh, ngay_dh_thanh_cong, pbh, ma_hrm_ctv_dai_ly) de bang thang
// cu va cac cot vai tro sales_* khong lech. Label ghi dung tieu de file
// goc (ke ca "Sdt KH" viet thuong d, "Trans_id", "TINH_QL_KH",
// "To chuc/chuoi") vi frontend map cot theo label (normHeader chi ha
// chu thuong + gon khoang trang, khong bo dau).
const TNTTTB_COLUMNS_47 = [
  { key: "stt", label: "STT", type: "number" },
  { key: "ma_lo", label: "Mã lô", type: "text" },
  { key: "ma_don_hang", label: "Mã đơn hàng", type: "text" },
  { key: "loai_don", label: "Loại đơn", type: "text" },
  { key: "loai_kenh", label: "Loại kênh", type: "text" },
  { key: "ma_dhsxkd", label: "Mã ĐHSXKD", type: "text" },
  { key: "trans_id", label: "Trans_id", type: "text" },
  { key: "nhom_san_pham", label: "Nhóm sản phẩm", type: "text" },
  { key: "san_pham", label: "Sản phẩm", type: "text" },
  { key: "sdt_mua", label: "SĐT mua", type: "text" },
  { key: "loai_sim", label: "Loại SIM", type: "text" },
  { key: "ma_ctv_dai_ly", label: "Mã CTV/Đại lý", type: "text" },
  { key: "ma_hrm_ctv_dai_ly", label: "Mã HRM CTV/Đại lý", type: "text" },
  { key: "ten_ctv_dai_ly", label: "Tên CTV/Đại lý", type: "text" },
  { key: "vai_tro", label: "Vai trò", type: "text" },
  { key: "sdt_kenh_ban", label: "SĐT kênh bán", type: "text" },
  { key: "ten_doanh_nghiep", label: "Tên doanh nghiệp", type: "text" },
  { key: "mst", label: "MST", type: "text" },
  { key: "don_vi", label: "Đơn vị", type: "text" },
  { key: "pbh", label: "PBH", type: "text" },
  { key: "to_chuc_chuoi", label: "Tổ chức/chuỗi", type: "text" },
  { key: "ten_kh", label: "Tên KH", type: "text" },
  { key: "sdt_kh", label: "Sđt KH", type: "text" },
  { key: "dia_chi_kh", label: "Địa chỉ KH", type: "text" },
  { key: "gia_tien_vnd", label: "Giá tiền (VNĐ)", type: "money" },
  { key: "ngay_tao_dh", label: "Ngày tạo ĐH", type: "date" },
  { key: "ngay_dh_thanh_cong", label: "Ngày ĐH thành công", type: "date" },
  { key: "trang_thai", label: "Trạng thái", type: "text" },
  { key: "thu_lao_tam_tinh", label: "Thù lao tạm tính (VNĐ)", type: "money" },
  { key: "thu_lao_thuc_tra", label: "Thù lao thực trả (VNĐ)", type: "money" },
  { key: "nguyen_nhan_khong_tinh_thu_lao", label: "Nguyên nhân không tính thù lao", type: "text" },
  { key: "ly_do_that_bai", label: "Lý do thất bại", type: "text" },
  { key: "ma_nvkd_ho_tro", label: "Mã NVKD hỗ trợ", type: "text" },
  { key: "ho_ten_nvkd_ho_tro", label: "Họ tên NVKD hỗ trợ", type: "text" },
  { key: "sdt_nvkd_ho_tro", label: "SĐT NVKD hỗ trợ", type: "text" },
  { key: "don_vi_nvkd_ho_tro", label: "Đơn vị của NVKD hỗ trợ", type: "text" },
  { key: "loai_hinh_thue_bao", label: "Loại hình thuê bao", type: "text" },
  { key: "tien_hoa_mang", label: "Tiền hòa mạng", type: "money" },
  { key: "tien_sim", label: "Tiền sim", type: "money" },
  { key: "tien_goi", label: "Tiền gói", type: "money" },
  { key: "chu_ky_goi", label: "Chu kỳ gói", type: "text" },
  { key: "request_id", label: "Request id", type: "text" },
  { key: "ma_nv_khoi_tao_sim", label: "Mã NV khởi tạo SIM", type: "text" },
  { key: "ma_nvsc", label: "Mã NVSC", type: "text" },
  { key: "ho_ten_nvsc", label: "Họ tên NVSC", type: "text" },
  { key: "sdt_nvsc", label: "SĐT NVSC", type: "text" },
  { key: "tinh_ql_kh", label: "TINH_QL_KH", type: "text" },
];
// Doanh thu truoc thue cua 1 dong ban hang, lam tron tung dong.
// - Loai san_luong (TNTTTB) va bang thang co DU 2 cot tien_hoa_mang +
//   tien_goi (mau 47 cot tu 22/12/2026): (Tien hoa mang + Tien goi) / 1,1,
//   KHONG tinh Tien sim, khong lay Gia tien (gia_tien_vnd = hoa mang +
//   sim + goi). Bang chi co 1 trong 2 cot tien moi thi khong dung cong
//   thuc moi (thieu du lieu, tranh tinh thieu).
// - Con lai (SMCS loai doanh_thu, va bang TNTTTB thang cu mau 15 cot chua
//   co 2 cot tien moi): cot gia da cau hinh (sales_price_col) / 1,1 nhu
//   truoc — so lich su thang cu khong ve 0; muon thang cu dung cong thuc
//   moi thi import lai thang do (Thay the) bang file goc 47 cot.
// Tra null khi bang khong co cot nao de tinh doanh thu (chi dem san luong).
function salesRevenueOf(t, r, cn, qty) {
  if (t.sales_kind === "san_luong" && cn.has("tien_hoa_mang") && cn.has("tien_goi")) {
    return Math.round((toNumber(r.tien_hoa_mang) + toNumber(r.tien_goi)) / 1.1 * qty);
  }
  if (t.sales_price_col && cn.has(t.sales_price_col)) {
    return Math.round(toNumber(r[t.sales_price_col]) / 1.1 * qty);
  }
  return null;
}
// Loai san_luong co phai nguon doanh thu khong (o cap loai du lieu):
// co cot gia da cau hinh, hoac la TNTTTB (doanh thu tu 2 cot tien moi ke
// ca khi admin xoa cot gia o muc 5.6). Bang thang cu the nao khong co cot
// tinh doanh thu thi salesRevenueOf tra null va dong do chi dem san luong.
function salesTypeHasRevenue(t) {
  if (t.sales_kind === "san_luong") return !!t.sales_price_col || t.code === "TNTTTB";
  return !!t.sales_price_col;
}
async function ensureTypes(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS loai_du_lieu (" +
    "id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT UNIQUE NOT NULL, name TEXT NOT NULL, " +
    "prefix TEXT NOT NULL, fmt TEXT NOT NULL DEFAULT 'MMYYYY', columns_json TEXT NOT NULL, " +
    "money_col TEXT, time_col TEXT, time_fallback_col TEXT, eload_col TEXT, vi_col TEXT, " +
    "sub_col TEXT, pkg_col TEXT, trans_col TEXT, status_col TEXT, reason_col TEXT, key_col TEXT, kenh_col TEXT, " +
    "sales_unit_col TEXT, sales_eload_col TEXT, sales_kenh_col TEXT, sales_price_col TEXT, sales_qty_col TEXT, " +
    "sales_result_col TEXT, sales_subtype_col TEXT, sales_kind TEXT, " +
    "builtin INTEGER NOT NULL DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP)"
  ).run();
  // CSDL cu co the chua co cot key_col / kenh_col (them sau) — bo sung neu thieu.
  try {
    const info = await env.DB.prepare("PRAGMA table_info(loai_du_lieu)").all();
    const names = new Set((info.results || []).map((c) => c.name));
    if (!names.has("key_col")) await env.DB.prepare("ALTER TABLE loai_du_lieu ADD COLUMN key_col TEXT").run();
    if (!names.has("kenh_col")) await env.DB.prepare("ALTER TABLE loai_du_lieu ADD COLUMN kenh_col TEXT").run();
    for (const c of ["sales_unit_col", "sales_eload_col", "sales_kenh_col", "sales_price_col", "sales_qty_col", "sales_result_col", "sales_subtype_col", "sales_kind"]) {
      if (!names.has(c)) await env.DB.prepare("ALTER TABLE loai_du_lieu ADD COLUMN " + c + " TEXT").run();
    }
  } catch (e) { /* PRAGMA khong co thi bo qua, cot se duoc them o lan tao bang sau */ }
  const c = await env.DB.prepare("SELECT COUNT(*) AS n FROM loai_du_lieu").first();
  if (c && c.n === 0) {
    for (const t of BUILTIN_TYPES) {
      await env.DB.prepare(
        "INSERT OR IGNORE INTO loai_du_lieu (code, name, prefix, fmt, columns_json, money_col, time_col, time_fallback_col, eload_col, vi_col, sub_col, pkg_col, trans_col, status_col, reason_col, key_col, kenh_col, builtin) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)"
      )
        .bind(t.code, t.name, t.prefix, t.fmt, JSON.stringify(t.columns), t.money_col, t.time_col, t.time_fallback_col, t.eload_col, t.vi_col, t.sub_col, t.pkg_col, t.trans_col, t.status_col, t.reason_col, t.key_col || "", t.kenh_col || "")
        .run();
    }
  }
  // Dong bo dinh nghia loai mac dinh (builtin) theo code moi nhat — vi du BCKH
  // doi sang dinh dang 18 truong moi. Chi cap nhat khi dinh nghia da luu khac
  // voi code (tranh ghi khong can thiet moi lan goi). Loai tu tao (builtin=0)
  // khong bi dong cham.
  for (const t of BUILTIN_TYPES) {
    const cur = await env.DB.prepare("SELECT * FROM loai_du_lieu WHERE code = ?").bind(t.code).first();
    if (!cur) {
      await env.DB.prepare(
        "INSERT OR IGNORE INTO loai_du_lieu (code, name, prefix, fmt, columns_json, money_col, time_col, time_fallback_col, eload_col, vi_col, sub_col, pkg_col, trans_col, status_col, reason_col, key_col, kenh_col, builtin) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)"
      )
        .bind(t.code, t.name, t.prefix, t.fmt, JSON.stringify(t.columns), t.money_col, t.time_col, t.time_fallback_col, t.eload_col, t.vi_col, t.sub_col, t.pkg_col, t.trans_col, t.status_col, t.reason_col, t.key_col || "", t.kenh_col || "")
        .run();
    } else if (cur.builtin) {
      const same =
        cur.name === t.name && cur.prefix === t.prefix && cur.fmt === t.fmt &&
        cur.columns_json === JSON.stringify(t.columns) &&
        (cur.money_col || "") === (t.money_col || "") && (cur.time_col || "") === (t.time_col || "") &&
        (cur.time_fallback_col || "") === (t.time_fallback_col || "") &&
        (cur.eload_col || "") === (t.eload_col || "") && (cur.vi_col || "") === (t.vi_col || "") &&
        (cur.sub_col || "") === (t.sub_col || "") && (cur.pkg_col || "") === (t.pkg_col || "") &&
        (cur.trans_col || "") === (t.trans_col || "") && (cur.status_col || "") === (t.status_col || "") &&
        (cur.reason_col || "") === (t.reason_col || "") && (cur.key_col || "") === (t.key_col || "") &&
        (cur.kenh_col || "") === (t.kenh_col || "");
      if (!same) {
        await env.DB.prepare(
          "UPDATE loai_du_lieu SET name = ?, prefix = ?, fmt = ?, columns_json = ?, money_col = ?, time_col = ?, time_fallback_col = ?, eload_col = ?, vi_col = ?, sub_col = ?, pkg_col = ?, trans_col = ?, status_col = ?, reason_col = ?, key_col = ?, kenh_col = ? WHERE code = ?"
        )
          .bind(t.name, t.prefix, t.fmt, JSON.stringify(t.columns), t.money_col, t.time_col, t.time_fallback_col, t.eload_col, t.vi_col, t.sub_col, t.pkg_col, t.trans_col, t.status_col, t.reason_col, t.key_col || "", t.kenh_col || "", t.code)
          .run();
      }
    }
  }
  // Nang cap MOT LAN cau hinh TNTTTB len mau 47 cot (22/12/2026). TNTTTB
  // la loai admin tu tao (builtin=0) nen vong dong bo builtin o tren
  // khong cham toi. Dieu kien kich hoat (idempotent, khong ghi de sua
  // tay sau nay):
  // - Chi chay khi chua co moc app_config 'tntttb_47col_migrated_v1'.
  //   Da co moc thi khong bao gio sua columns_json TNTTTB nua, ke ca khi
  //   anh sua tay o muc 5.6 (xoa/them/doi cot) — sua tay duoc giu nguyen.
  // - Chua co loai TNTTTB thi khong ghi moc (tao loai sau van duoc nang).
  // - Da du 47 key cua mau thi chi ghi moc, khong sua gi.
  // - Thieu cot va moi cot hien co deu thuoc mau 47 (vd mau cu 15 cot):
  //   thay columns_json bang dung 47 cot theo thu tu file goc.
  // - Thieu cot nhung co cot tu tao ngoai mau: giu nguyen cac cot hien
  //   co (thu tu + label + type), chi bo sung cac cot mau con thieu vao
  //   cuoi — khong pha cau hinh anh da tu sua truoc khi nang cap.
  // Chi sua columns_json; giu nguyen moi sales_*_col va cot vai tro khac.
  try {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS app_config (key TEXT PRIMARY KEY, value TEXT)").run();
    const marker = await env.DB.prepare("SELECT value FROM app_config WHERE key = 'tntttb_47col_migrated_v1'").first();
    if (!marker) {
      const cur = await env.DB.prepare("SELECT id, columns_json FROM loai_du_lieu WHERE code = 'TNTTTB'").first();
      if (cur) {
        let cols = [];
        try { cols = JSON.parse(cur.columns_json || "[]"); } catch (e) { cols = null; }
        if (Array.isArray(cols)) {
          const have = new Set(cols.map((c) => c && c.key).filter(Boolean));
          const missing = TNTTTB_COLUMNS_47.filter((c) => !have.has(c.key));
          if (missing.length) {
            const tplKeys = new Set(TNTTTB_COLUMNS_47.map((c) => c.key));
            const allKnown = cols.every((c) => c && tplKeys.has(c.key));
            const next = allKnown ? TNTTTB_COLUMNS_47 : cols.concat(missing);
            await env.DB.prepare("UPDATE loai_du_lieu SET columns_json = ? WHERE id = ?")
              .bind(JSON.stringify(next), cur.id).run();
          }
          await env.DB.prepare("INSERT INTO app_config (key, value) VALUES ('tntttb_47col_migrated_v1', ?) ON CONFLICT(key) DO NOTHING")
            .bind(saigonNow()).run();
        }
      }
    }
  } catch (e) { /* nang cap that bai thi lan goi sau thu lai, khong chan API */ }
}
async function getDataTypes(env) {
  await ensureTypes(env);
  const res = await env.DB.prepare("SELECT * FROM loai_du_lieu ORDER BY builtin DESC, code").all();
  return (res.results || []).map((r) => {
    let cols = [];
    try { cols = JSON.parse(r.columns_json || "[]"); } catch (e) { cols = []; }
    return { ...r, columns: cols, builtin: !!r.builtin };
  });
}
function typeColumnsSQL(t) {
  return (t.columns || []).map((c) => [c.key, c.type === "money" || c.type === "number" ? "REAL" : "TEXT"]);
}
// Dung "nguon bao cao" tu 1 loai du lieu: cot tien, cot thoi gian va dieu kien
// phan quyen (user thuong chi thay dong co so_eload / so_vi cua chinh minh).
// ---- Danh sach kenh ban / CBCNV theo thang (import hang thang) ----
// Moi thang 1 bang: kenh_ban_MMYYYY, cbcnv_MMYYYY. Khi tong hop bao cao,
// he thong UU TIEN map don vi + ten kenh tu bang cua thang do; bang
// nguoi_dung chi dung de map phu khi bang thang khong map duoc.
const KENH_BAN_PREFIX = "kenh_ban";
const CBCNV_PREFIX = "cbcnv";
const KENH_BAN_COLS = [["iddaily", "TEXT"], ["don_vi", "TEXT"], ["don_vi_id", "INTEGER"], ["ten_diem_ban", "TEXT"], ["id_hrm", "TEXT"], ["ma_kenh", "TEXT"], ["loai_kenh", "TEXT"], ["hang_kenh", "TEXT"], ["ngay_khai_bao", "TEXT"], ["quan_huyen", "TEXT"], ["phuong_xa", "TEXT"], ["dia_chi", "TEXT"], ["lat", "TEXT"], ["lng", "TEXT"], ["ten_nv_bh", "TEXT"], ["ma_nv_quan_ly", "TEXT"], ["so_eload", "TEXT"], ["trang_thai_phe_duyet", "TEXT"], ["user_ccbs", "TEXT"], ["phuong_xa_moi", "TEXT"], ["diem_ban_co_hinh_anh", "TEXT"]];
const CBCNV_COLS = [["ma_hrm", "TEXT"], ["phong_ban", "TEXT"], ["bo_phan", "TEXT"], ["ho_ten", "TEXT"], ["chuc_danh", "TEXT"], ["vi_tri_cong_viec", "TEXT"], ["email", "TEXT"], ["sdt", "TEXT"], ["user_ccbs", "TEXT"], ["user_dhsxkd", "TEXT"], ["ma_smcs", "TEXT"], ["user_ccos", "TEXT"], ["don_vi", "TEXT"], ["don_vi_id", "INTEGER"], ["loai_lao_dong", "TEXT"], ["khoi", "TEXT"]];
// monthKey "YYYY-MM" -> ten bang "prefix_MMYYYY"
function monthTableName(prefix, mk) {
  const m = String(mk || "").match(/^(\d{4})-(\d{2})$/);
  if (!m) return null;
  return prefix + "_" + m[2] + m[1];
}
async function monthTableExists(env, prefix, mk) {
  const name = monthTableName(prefix, mk);
  if (!name) return null;
  const r = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name = ?").bind(name).first();
  return r ? name : null;
}
// Map ma kenh -> diem ban, dung lam fallback khi so Eload trong bang du lieu
// khong khop voi so_eload cua tai khoan diem ban (VD: TNTTTB ghi
// sdt_kenh_ban la so khac). Thu tu uu tien: ma_kenh cua tai khoan truoc,
// roi id_hrm / ma_kenh / iddaily trong bang kenh_ban cua thang chi dinh
// (doi chieu qua so_eload cua dong kenh do). Key da chuan hoa (nhu normE).
async function buildPosCodeMap(env, posByEload, normE, monthKey) {
  const byCode = {};
  for (const e in posByEload) {
    const p = posByEload[e];
    const c = normE(p.ma_kenh || "");
    if (c && !byCode[c]) byCode[c] = p;
  }
  if (monthKey) {
    try {
      const kbT = await monthTableExists(env, KENH_BAN_PREFIX, monthKey);
      if (kbT) {
        const krs = (await env.DB.prepare('SELECT * FROM "' + kbT + '"').all()).results || [];
        for (const r of krs) {
          const p = posByEload[normE(r.so_eload)];
          if (!p) continue;
          for (const col of ["id_hrm", "ma_kenh", "iddaily"]) {
            const c = normE(r[col]);
            if (c && !byCode[c]) byCode[c] = p;
          }
        }
      }
    } catch (e2) { /* bo qua khi chua co bang thang */ }
  }
  return byCode;
}
// Tong hop doanh thu + san luong theo diem ban cho 1 thang — CUNG QUY TAC nhu
// /api/sales-overview (Eload truoc, fallback ma kenh qua bang kenh_ban thang
// do; san luong chi tu loai san_luong co loai_don du + Vai tro DUQ; doanh thu
// TNTTTB mau 47 cot = (tien_hoa_mang + tien_goi) / 1,1, bang cu mau 15 cot
// va SMCS = cot gia / 1,1, lam tron tung dong (salesRevenueOf); dong
// "Dang ky khong thanh cong"
// bi loai), phuc vu popup Ban do kenh ban. Tra ve Map: eload chuan hoa ->
// { subs, revenue }.
async function monthPosSales(env, mk) {
  const out = new Map();
  const types = await getDataTypes(env);
  const stypes = types.filter((x) => {
    if (x.sales_kind === "san_luong") return x.sales_unit_col && x.sales_eload_col;
    return (x.sales_kind === "doanh_thu" || !x.sales_kind) && x.sales_unit_col && x.sales_eload_col && x.sales_price_col;
  });
  if (!stypes.length) return out;
  const normE = (s) => String(s == null ? "" : s).trim().toUpperCase().replace(/\s+/g, "");
  const posRows = (await env.DB.prepare("SELECT u.id, u.so_eload FROM nguoi_dung u WHERE u.role = 'user' AND u.so_eload IS NOT NULL AND TRIM(u.so_eload) != ''").all()).results || [];
  const posByEload = {};
  for (const pr of posRows) { const e = normE(pr.so_eload); if (e && !posByEload[e]) posByEload[e] = pr; }
  const posByCode = await buildPosCodeMap(env, posByEload, normE, mk);
  for (const t of stypes) {
    const needPrice = t.sales_kind !== "san_luong";
    const isSubsSrc = t.sales_kind === "san_luong";
    const isRevSrc = !isSubsSrc;
    const isSubsRevSrc = isSubsSrc && salesTypeHasRevenue(t);
    const needCols = [t.sales_unit_col, t.sales_eload_col];
    if (t.sales_price_col && needPrice) needCols.push(t.sales_price_col);
    if (t.sales_qty_col) needCols.push(t.sales_qty_col);
    if (t.sales_result_col) needCols.push(t.sales_result_col);
    const tables = await listMonthlyTables(env, t.prefix);
    for (const tbl of tables) {
      if (tableMonthKey(tbl) !== mk) continue;
      const cols = (await env.DB.prepare("PRAGMA table_info(" + tbl + ")").all()).results || [];
      const cn = new Set(cols.map((c) => c.name));
      if (!needCols.every((c) => cn.has(c))) continue;
      let loaiDonCol = null, vaiTroCol = null;
      if (isSubsSrc) {
        for (const c of cn) {
          const cl = String(c).toLowerCase();
          if (cl === "loai_don") loaiDonCol = c;
          else if (cl === "vai_tro" || cl === "vaitro") vaiTroCol = c;
        }
      }
      const rows = (await env.DB.prepare("SELECT * FROM " + tbl).all()).results || [];
      for (const r of rows) {
        let e = normE(r[t.sales_eload_col]);
        let pos = posByEload[e];
        if (!pos && t.sales_kenh_col && cn.has(t.sales_kenh_col)) {
          const code = normE(r[t.sales_kenh_col]);
          if (code) { pos = posByCode[code]; if (pos) e = normE(pos.so_eload); }
        }
        if (!pos) continue;
        const kq = t.sales_result_col ? String(r[t.sales_result_col] == null ? "" : r[t.sales_result_col]).trim() : "";
        if (kq && kq.toLowerCase() === "đăng ký không thành công") continue;
        if (isSubsSrc && loaiDonCol) {
          const ld = r[loaiDonCol];
          if (ld == null || String(ld).trim() === "") continue;
        }
        let isDuqRow = true;
        if (isSubsSrc && vaiTroCol) isDuqRow = normLoaiKenh(r[vaiTroCol]) === "DUQ";
        let qty = t.sales_qty_col ? toNumber(r[t.sales_qty_col]) : 0;
        if (!qty || qty <= 0) qty = 1;
        const subAdd = isSubsSrc && isDuqRow ? qty : 0;
        const revOf = salesRevenueOf(t, r, cn, qty);
        const revAdd = ((isRevSrc && needPrice) || (isSubsRevSrc && isDuqRow)) && revOf !== null ? revOf : 0;
        if (!subAdd && !revAdd) continue;
        const a = out.get(e) || { subs: 0, revenue: 0 };
        a.subs += subAdd; a.revenue += revAdd;
        out.set(e, a);
      }
    }
  }
  return out;
}
// Bang kenh_ban/cbcnv cua thang chua bang du lieu (table: HHBG_102026...).
// Tra ve { kbTable, cbTable } (ten bang hoac null neu thang do chua import).
async function mapTablesFor(env, table) {
  const mk = tableMonthKey(table);
  if (!mk) return {};
  return {
    kbTable: await monthTableExists(env, KENH_BAN_PREFIX, mk),
    cbTable: await monthTableExists(env, CBCNV_PREFIX, mk),
  };
}

function buildSource(t, meUser, overrideUnitId, mapTables) {
  const time = t.time_fallback_col
    ? "COALESCE(NULLIF(" + t.time_col + ", ''), " + t.time_fallback_col + ")"
    : t.time_col;
  const ownParts = [], ownBinds = [];
  if (t.eload_col) { ownParts.push(t.eload_col + " = ?"); ownBinds.push(meUser.so_eload || "__none__"); }
  if (t.vi_col) { ownParts.push(t.vi_col + " = ?"); ownBinds.push(meUser.so_vi || "__none__"); }
  // Cot khoa nghiep vu (VD: BCKH map theo Ma HRM/SDT SMCS): doi chieu voi ca
  // ma_hrm va sdt_nhan_vien cua user vi 1 cot khoa co the chua ma HRM hoac SDT.
  if (t.key_col) {
    ownParts.push("(" + t.key_col + " = ? OR " + t.key_col + " = ?)");
    ownBinds.push(meUser.ma_hrm || "__none__", meUser.sdt_nhan_vien || "__none__");
  }
  // Cot Ma kenh: dinh danh diem ban on dinh nhat (co san ca o tai khoan cu).
  if (t.kenh_col) { ownParts.push(t.kenh_col + " = ?"); ownBinds.push(meUser.ma_kenh || "__none__"); }
  // Loc theo don vi (danh cho Lanh dao don vi): cac giao dich cua user
  // thuoc don vi cua lanh dao VA MOI DON VI TRUC THUOC trong cay don vi
  // (don_vi.parent_id) — vi du lanh dao cap tinh thay toan tinh, lanh dao
  // cap khu vuc chi thay khu vuc do + cac don vi con cua no.
  // UU TIEN map qua bang thang (kenh_ban_MMYYYY / cbcnv_MMYYYY) cua thang
  // du lieu; nguoi_dung chi la fallback khi bang thang khong map duoc
  // (dinh danh khong co trong bang thang, hoac co nhung chua gan don vi).
  // overrideUnitId: khi loc bao cao theo 1 don vi cu the (tham so don_vi),
  // cay lay goc tai don vi do thay vi don vi cua nguoi dung.
  const mt = mapTables || {};
  const unitRoot = overrideUnitId != null ? overrideUnitId : meUser.don_vi_id;
  const unitParts = [], unitBinds = [];
  // Doan SQL "dataCol IN (danh sach dinh danh thuoc cay don vi)".
  // monthCols: cot dinh danh trong bang thang; userCols: cot tuong ung trong
  // nguoi_dung. Khong co bang thang -> giu nguyen logic cu.
  const subtree = "WITH RECURSIVE subtree(id) AS (SELECT ? UNION ALL SELECT d.id FROM don_vi d JOIN subtree s ON d.parent_id = s.id)";
  const mapUnit = (dataCol, monthCols, userCols, monthTable) => {
    if (!monthTable) {
      return userCols.map((uc) => dataCol + " IN (" + subtree + " SELECT " + uc + " FROM nguoi_dung WHERE don_vi_id IN (SELECT id FROM subtree))");
    }
    const prim = monthCols.map((mc) => 'SELECT "' + mc + '" AS idf, don_vi_id FROM "' + monthTable + '" WHERE don_vi_id IS NOT NULL').join(" UNION ");
    const fb = userCols.map((uc) => {
      const notMapped = monthCols.map((mc) => 'NOT EXISTS (SELECT 1 FROM "' + monthTable + '" m WHERE m."' + mc + '" = nguoi_dung."' + uc + '" AND m.don_vi_id IS NOT NULL)').join(" AND ");
      return "SELECT " + uc + " AS idf, don_vi_id FROM nguoi_dung WHERE don_vi_id IS NOT NULL AND " + notMapped;
    }).join(" UNION ");
    return [dataCol + " IN (" + subtree + " SELECT idf FROM (" + prim + " UNION " + fb + ") WHERE don_vi_id IN (SELECT id FROM subtree))"];
  };
  if (unitRoot) {
    if (t.eload_col) for (const p of mapUnit(t.eload_col, ["so_eload"], ["so_eload"], mt.kbTable)) { unitParts.push(p); unitBinds.push(unitRoot); }
    if (t.vi_col) { unitParts.push(t.vi_col + " IN (" + subtree + " SELECT so_vi FROM nguoi_dung WHERE don_vi_id IN (SELECT id FROM subtree))"); unitBinds.push(unitRoot); }
    if (t.key_col) for (const p of mapUnit(t.key_col, ["ma_hrm", "sdt", "ma_smcs"], ["ma_hrm", "sdt_nhan_vien"], mt.cbTable)) { unitParts.push(p); unitBinds.push(unitRoot); }
    if (t.kenh_col) for (const p of mapUnit(t.kenh_col, ["ma_kenh", "iddaily", "id_hrm"], ["ma_kenh"], mt.kbTable)) { unitParts.push(p); unitBinds.push(unitRoot); }
  }
  // Loc "Chua xac dinh" (don_vi ao, chi admin/subadmin): cac dong KHONG map
  // duoc voi bat ky user nao co don vi (user chua gan don vi hoac dong khong
  // khop dinh danh nao). Moi chieu map deu chan NULL/rong de tranh kieu
  // 3 gia tri cua SQL lam mat dong (vd: dong chi co ma_kenh khong khop van
  // phai roi vao "Chua xac dinh" du so_vi cua no la NULL).
  const unmappedParts = [];
  if (t.eload_col) unmappedParts.push("(" + t.eload_col + " IS NOT NULL AND " + t.eload_col + " <> '' AND " + t.eload_col + " IN (SELECT so_eload FROM nguoi_dung WHERE don_vi_id IS NOT NULL AND so_eload IS NOT NULL AND so_eload <> ''))");
  if (t.vi_col) unmappedParts.push("(" + t.vi_col + " IS NOT NULL AND " + t.vi_col + " <> '' AND " + t.vi_col + " IN (SELECT so_vi FROM nguoi_dung WHERE don_vi_id IS NOT NULL AND so_vi IS NOT NULL AND so_vi <> ''))");
  if (t.key_col) unmappedParts.push("((" + t.key_col + " IS NOT NULL AND " + t.key_col + " <> '' AND " + t.key_col + " IN (SELECT ma_hrm FROM nguoi_dung WHERE don_vi_id IS NOT NULL AND ma_hrm IS NOT NULL AND ma_hrm <> '')) OR (" + t.key_col + " IS NOT NULL AND " + t.key_col + " <> '' AND " + t.key_col + " IN (SELECT sdt_nhan_vien FROM nguoi_dung WHERE don_vi_id IS NOT NULL AND sdt_nhan_vien IS NOT NULL AND sdt_nhan_vien <> '')))");
  if (t.kenh_col) unmappedParts.push("(" + t.kenh_col + " IS NOT NULL AND " + t.kenh_col + " <> '' AND " + t.kenh_col + " IN (SELECT ma_kenh FROM nguoi_dung WHERE don_vi_id IS NOT NULL AND ma_kenh IS NOT NULL AND ma_kenh <> ''))");
  // Bang thang cung duoc tinh la "da map" (uu tien truoc nguoi_dung)
  if (mt.kbTable) {
    if (t.eload_col) unmappedParts.push("(" + t.eload_col + " IS NOT NULL AND " + t.eload_col + " <> '' AND " + t.eload_col + " IN (SELECT so_eload FROM \"" + mt.kbTable + "\" WHERE don_vi_id IS NOT NULL AND so_eload IS NOT NULL AND so_eload <> ''))");
    if (t.kenh_col) unmappedParts.push("(" + t.kenh_col + " IS NOT NULL AND " + t.kenh_col + " <> '' AND (" + t.kenh_col + " IN (SELECT ma_kenh FROM \"" + mt.kbTable + "\" WHERE don_vi_id IS NOT NULL AND ma_kenh IS NOT NULL AND ma_kenh <> '') OR " + t.kenh_col + " IN (SELECT iddaily FROM \"" + mt.kbTable + "\" WHERE don_vi_id IS NOT NULL AND iddaily IS NOT NULL AND iddaily <> '') OR " + t.kenh_col + " IN (SELECT id_hrm FROM \" + mt.kbTable + \" WHERE don_vi_id IS NOT NULL AND id_hrm IS NOT NULL AND id_hrm <> '')))");
  }
  if (mt.cbTable && t.key_col) unmappedParts.push("((" + t.key_col + " IS NOT NULL AND " + t.key_col + " <> '' AND " + t.key_col + " IN (SELECT ma_hrm FROM \"" + mt.cbTable + "\" WHERE don_vi_id IS NOT NULL AND ma_hrm IS NOT NULL AND ma_hrm <> '')) OR (" + t.key_col + " IS NOT NULL AND " + t.key_col + " <> '' AND " + t.key_col + " IN (SELECT sdt FROM \"" + mt.cbTable + "\" WHERE don_vi_id IS NOT NULL AND sdt IS NOT NULL AND sdt <> '')) OR (" + t.key_col + " IS NOT NULL AND " + t.key_col + " <> '' AND " + t.key_col + " IN (SELECT ma_smcs FROM \"" + mt.cbTable + "\" WHERE don_vi_id IS NOT NULL AND ma_smcs IS NOT NULL AND ma_smcs <> '')))");
  const unmapped = unmappedParts.length ? "NOT (" + unmappedParts.join(" OR ") + ")" : "1=1";
  return {
    code: t.code, prefix: t.prefix, money: t.money_col, time,
    type: t,
    own: ownParts.length ? "(" + ownParts.join(" OR ") + ")" : "(1 = 0)",
    ownBinds,
    unit: unitParts.length ? "(" + unitParts.join(" OR ") + ")" : "(1 = 0)",
    unitBinds,
    eloadCol: t.eload_col || null, viCol: t.vi_col || null,
    subCol: t.sub_col || null, pkgCol: t.pkg_col || null,
    transCol: t.trans_col || null, statusCol: t.status_col || null, reasonCol: t.reason_col || null,
    keyCol: t.key_col || null, kenhCol: t.kenh_col || null,
    unmapped,
  };
}

// Giai quyet tham so loc don_vi cho bao cao: admin/subadmin duoc loc bat ky
// don vi; lanh dao chi duoc loc don vi trong cay cua minh; user thuong khong
// duoc loc. Tra ve { ok, unit } — unit null nghia la khong loc.
async function resolveScopeUnit(env, me, isLeaderLike, isPrivileged, donViParam) {
  if (donViParam === null || donViParam === undefined || donViParam === "") return { ok: true, unit: null };
  // Don vi ao "Chua xac dinh" (don_vi=0): so lieu chua map duoc voi don vi
  // nao — chi admin/subadmin moi xem duoc vi so lieu nay nam ngoai moi cay
  // don vi cua lanh dao.
  if (donViParam === "0" || donViParam === 0) {
    if (!isPrivileged) return { ok: false, msg: "So lieu chua xac dinh don vi chi admin/subadmin moi xem duoc", code: 403 };
    return { ok: true, unit: 0 };
  }
  const id = Number(donViParam);
  if (!id) return { ok: false, msg: "Don vi loc khong hop le", code: 422 };
  const unit = await env.DB.prepare("SELECT id FROM don_vi WHERE id = ?").bind(id).first();
  if (!unit) return { ok: false, msg: "Don vi khong ton tai: " + donViParam, code: 422 };
  if (!isPrivileged) {
    if (!isLeaderLike || !me.don_vi_id) return { ok: false, msg: "Tai khoan khong co quyen loc theo don vi", code: 403 };
    const inside = await env.DB.prepare(unitSubtreeCTE() + " SELECT 1 FROM don_vi WHERE id = ? AND id IN (SELECT id FROM subtree)").bind(me.don_vi_id, id).first();
    if (!inside) return { ok: false, msg: "Don vi khong thuoc pham vi cua ban", code: 403 };
  }
  return { ok: true, unit: id };
}

// Giai ma tham so loc "Theo diem ban" (?diem_ban=<id>): chi nhan tai khoan
// diem ban (role='user'). Admin/subadmin loc diem ban bat ky; lanh dao
// (va chuyen vien tuong duong) chi loc diem ban trong cay don vi cua minh;
// user thuong/nhan su khac chi duoc loc chinh minh.
async function resolvePosUser(env, me, isPrivileged, isLeaderLike, posParam) {
  if (posParam === null || posParam === undefined || posParam === "") return { ok: true, pos: null };
  const id = Number(posParam);
  if (!id) return { ok: false, msg: "Diem ban loc khong hop le", code: 422 };
  const pos = await env.DB.prepare(
    "SELECT id, ho_ten, username, role, so_eload, so_vi, ma_hrm, sdt_nhan_vien, ma_kenh, don_vi_id FROM nguoi_dung WHERE id = ?"
  ).bind(id).first();
  if (!pos || pos.role !== "user") return { ok: false, msg: "Diem ban khong ton tai", code: 422 };
  if (!isPrivileged) {
    if (isLeaderLike && me.don_vi_id) {
      if (!pos.don_vi_id) return { ok: false, msg: "Diem ban khong thuoc pham vi cua ban", code: 403 };
      const inside = await env.DB.prepare(unitSubtreeCTE() + " SELECT 1 FROM don_vi WHERE id = ? AND id IN (SELECT id FROM subtree)").bind(me.don_vi_id, pos.don_vi_id).first();
      if (!inside) return { ok: false, msg: "Diem ban khong thuoc pham vi cua ban", code: 403 };
    } else if (pos.id !== me.id) {
      return { ok: false, msg: "Ban chi duoc loc theo diem ban cua chinh minh", code: 403 };
    }
  }
  return { ok: true, pos };
}

// Chuan hoa trang thai chi tra de xep vao nhom "Thanh cong" / "Khong thanh cong".
// Thanh cong = dung 1 trong 2 trang thai anh Tuan chot: "Thanh cong" hoac
// "Da chi tra thu lao thanh cong" (khong phan biet hoa/thuong, co/khong dau,
// thua khoang trang). Moi trang thai khac (ke ca de trong) = khong thanh cong.
function normStatus(s) {
  return String(s || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d").replace(/Đ/g, "D").toLowerCase().trim();
}
function isSuccessStatus(s) {
  const n = normStatus(s);
  return n === "thanh cong" || n === "da chi tra thu lao thanh cong";
}
// Tham so loc trang thai chi tra (?trang_thai=): "success" (mac dinh) = chi
// tinh giao dich thanh cong; "fail" = chi tinh giao dich khong thanh cong;
// "all" = tinh tat ca (khong loc theo trang thai).
function parseStatusFilter(v) { return v === "fail" ? "fail" : v === "all" ? "all" : "success"; }

// Tong hop bao cao dung chung cho /api/reports/summary va /api/reports/by-unit.
// scopeUnit: null = pham vi mac dinh theo vai tro; so = goc cay don vi can loc.
// statusFilter: "success" (mac dinh) / "fail" / "all" (khong loc).
async function aggregateSummary(env, me, isPrivileged, isUnitScoped, { from, to, group, loai, scopeUnit, statusFilter, posUser }) {
  const groupExpr = group === "month" ? "substr(tg, 1, 7)" : "substr(tg, 1, 10)";
  const stFilter = parseStatusFilter(statusFilter);
  const types = await getDataTypes(env);
  // Build source THEO TUNG BANG THANG: thang nao lay bang kenh_ban/cbcnv cua
  // thang do de map don vi (uu tien), nguoi_dung chi fallback.
  // Bao cao chi tra hoa hong chi tong hop loai CHI TRA (khong co sales_kind):
  // loai ban hang (SMCS/TNTTTB) la so lieu doanh thu/san luong phuc vu bao
  // cao ban hang, khong phai hoa hong chi tra, dua vao day gay hieu nham.
  // Hoa hong khuyen khich (HHKK) gop chung vao Chi tra hoa hong ban goi
  // (HHBG): khi loc HHBG thi cong ca so lieu HHKK (11/11/2026).
  const srcTypes = types
    .filter((t) => (loai === "ALL" || t.code === loai || (loai === "HHBG" && t.code === "HHKK")) && t.money_col && t.time_col && !t.sales_kind);
  // Truy van tung bang thang roi cong don ket qua trong JS.
  // (Cach cu ghep tat ca bang bang UNION ALL thanh 1 cau SQL khong lo
  //  se vuot gioi han "too many terms in compound SELECT" cua D1.)
  const agg = new Map();
  // Bang thang cu khong khop dinh nghia moi thi thu doc theo dinh dang cu
  // (VD: bang BCKH thang cu theo mau cu) — chi bo qua co bao cao khi ca
  // hai dinh dang deu khong doc duoc, thay vi lam hong toan bo bao cao.
  const skippedTables = [];
  const legacyTables = [];
  for (const tp of srcTypes) {
    const tables = await listMonthlyTables(env, tp.prefix);
    for (const t of tables) {
      if (!tableInRange(t, tp.prefix, from, to)) continue;
      const mapTables = await mapTablesFor(env, t);
      const runSummaryTable = async (src) => {
        const buildSQL = (withStatus) => {
          const innerCols = [src.time + " AS tg", src.money + " AS tien"];
          if (src.eloadCol) innerCols.push(src.eloadCol);
          if (src.viCol) innerCols.push(src.viCol);
          if (src.keyCol) innerCols.push(src.keyCol);
          if (src.kenhCol) innerCols.push(src.kenhCol);
          if (withStatus) innerCols.push('"' + src.statusCol + '" AS tt');
          let sql =
            'SELECT ' + groupExpr + ' AS ky' + (withStatus ? ', tt' : '') + ', COUNT(*) AS so_giao_dich, COALESCE(SUM(tien), 0) AS tong_tien FROM (SELECT ' +
            innerCols.join(", ") + ' FROM "' + t + '") WHERE substr(tg, 1, 10) BETWEEN ? AND ?';
          const localBinds = [from, to];
          if (posUser) { sql += " AND " + src.own; localBinds.push(...src.ownBinds); }
          else if (scopeUnit != null) {
            if (scopeUnit === 0) { sql += " AND " + src.unmapped; }
            else { sql += " AND " + src.unit; localBinds.push(...src.unitBinds); }
          }
          else if (!isPrivileged) {
            if (isUnitScoped) { sql += " AND " + src.unit; localBinds.push(...src.unitBinds); }
            else { sql += " AND " + src.own; localBinds.push(...src.ownBinds); }
          }
          sql += withStatus ? " GROUP BY ky, tt" : " GROUP BY ky";
          return { sql, localBinds };
        };
        // Uu tien doc kem cot trang thai de phan nhom success/fail trong JS
        // (chuan hoa day du: hoa/thuong, dau, khoang trang — tranh bay "Khong
        // thanh cong" neu so sanh chuoi don gian). Bang khong co cot trang
        // thai thi roi ve cach tinh cu: success cong het, fail bo qua.
        if (src.statusCol) {
          try {
            const q = buildSQL(true);
            const r = await env.DB.prepare(q.sql).bind(...q.localBinds).all();
            return { rows: r.results || [], withStatus: true };
          } catch (e) {
            if (!/no such column/i.test(e.message || "")) throw e;
          }
        }
        const q = buildSQL(false);
        const r = await env.DB.prepare(q.sql).bind(...q.localBinds).all();
        return { rows: r.results || [], withStatus: false };
      };
      let res, usedLegacy = false;
      try { res = await runSummaryTable(buildSource(tp, posUser || me, scopeUnit, mapTables)); }
      catch (e) {
        const legacy = LEGACY_SCHEMAS[tp.code];
        if (!legacy) { skippedTables.push(t); continue; }
        try { res = await runSummaryTable(buildSource({ ...tp, ...legacy }, posUser || me, scopeUnit, mapTables)); usedLegacy = true; }
        catch (e2) { skippedTables.push(t); continue; }
      }
      if (usedLegacy) legacyTables.push(t);
      for (const r of res.rows || []) {
        if (stFilter !== "all") {
          if (res.withStatus) {
            if ((isSuccessStatus(r.tt) ? "success" : "fail") !== stFilter) continue;
          } else if (stFilter === "fail") continue;
        }
        const cur = agg.get(r.ky) || { ky: r.ky, so_giao_dich: 0, tong_tien: 0 };
        cur.so_giao_dich += r.so_giao_dich || 0;
        cur.tong_tien += r.tong_tien || 0;
        agg.set(r.ky, cur);
      }
    }
  }
  const rows = [...agg.values()].sort((a, b) => String(a.ky || "").localeCompare(String(b.ky || "")));
  return {
    rows,
    tong_giao_dich: rows.reduce((a, r) => a + (r.so_giao_dich || 0), 0),
    tong_tien: rows.reduce((a, r) => a + (r.tong_tien || 0), 0),
    skipped_tables: skippedTables,
    legacy_tables: legacyTables,
  };
}
function tableNameForType(t, thang, nam) {
  const mm = String(thang).padStart(2, "0");
  return t.prefix + "_" + mm + (t.fmt === "MMYY" ? String(nam).slice(-2) : nam);
}
function createTableSQL(table, columns) {
  const cols = columns.map(([n, t]) => '"' + n + '" ' + t).join(", ");
  return (
    'CREATE TABLE IF NOT EXISTS "' + table + '" (id INTEGER PRIMARY KEY AUTOINCREMENT, ' +
    cols + ', imported_by TEXT, imported_at TEXT DEFAULT CURRENT_TIMESTAMP)'
  );
}
// Bo sung cot moi cho bang thang cu (VD: cbcnv_102026 chi co 7 cot cu) khi
// import them (che do Cap nhat) — tranh loi INSERT vao cot khong ton tai.
async function ensureListColumns(env, table, columns) {
  const res = await env.DB.prepare("PRAGMA table_info(" + table + ")").all();
  const have = new Set((res.results || []).map((r) => r.name));
  for (const [n, t] of columns) {
    if (!have.has(n)) await env.DB.prepare('ALTER TABLE "' + table + '" ADD COLUMN "' + n + '" ' + t).run();
  }
}
async function listMonthlyTables(env, prefix) {
  const res = await env.DB.prepare(
    "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE ? ORDER BY name"
  )
    .bind(prefix + "_%")
    .all();
  return (res.results || []).map((r) => r.name);
}
// Thoi gian import gan nhat cua 1 bang thang: MAX(imported_at) cua cac dong
// (cot imported_at do createTableSQL them, DEFAULT CURRENT_TIMESTAMP = gio
// UTC). Doi sang gio Sai Gon (+7h) de hien thi. Bang cu chua co cot nay
// (tao truoc khi them cot) thi tra null — giao dien hien "—".
async function lastImportAt(env, name) {
  try {
    const r = await env.DB.prepare('SELECT datetime(MAX(imported_at), \'+7 hours\') AS t FROM "' + name + '"').first();
    return r && r.t ? r.t : null;
  } catch (e) { return null; }
}
function tableInRange(name, loai, from, to) {
  // from/to: 'YYYY-MM-DD'. Ten bang: HHBG_MMYYYY hoac BCKH_MMYY -> lay thang dau & cuoi.
  const m = name.match(/_(\d{2})(\d{2,4})$/);
  if (!m) return false;
  let year = parseInt(m[2], 10);
  if (m[2].length === 2) year += 2000;
  const month = parseInt(m[1], 10);
  const first = year + "-" + String(month).padStart(2, "0") + "-01";
  const lastDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  const last = year + "-" + String(month).padStart(2, "0") + "-" + String(lastDay).padStart(2, "0");
  return last >= from && first <= to;
}

// ---- Khoa bang thay the theo tung bang thang ----
// Bang khoa_bang luu quyet dinh rieng cua admin (khoa = 1, mo = 0).
// Neu chua co dong nao: mac dinh thang hien tai MO (duoc thay the),
// cac thang truoc do KHOA (chi admin moi thay the).
async function ensureTableLocks(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS khoa_bang (ten_bang TEXT PRIMARY KEY, khoa INTEGER NOT NULL DEFAULT 1, updated_by TEXT, updated_at TEXT)"
  ).run();
}
function tableMonthKey(name) {
  const m = name.match(/_(\d{2})(\d{2,4})$/);
  if (!m) return null;
  let year = parseInt(m[2], 10);
  if (m[2].length === 2) year += 2000;
  return year + "-" + m[1];
}
async function isTableLocked(env, name) {
  await ensureTableLocks(env);
  const row = await env.DB.prepare("SELECT khoa FROM khoa_bang WHERE ten_bang = ?").bind(name).first();
  if (row) return !!row.khoa;
  const mk = tableMonthKey(name);
  if (!mk) return false;
  return mk < saigonNow().slice(0, 7); // thang truoc thang hien tai: mac dinh khoa
}

// ---- Danh muc goi cuoc ----
const GOI_CUOC_CYCLES = ["1T", "3T", "6T", "12T", "18T", "24T", "36T"];
async function ensurePackages(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS goi_cuoc (id INTEGER PRIMARY KEY AUTOINCREMENT, ten_goi TEXT NOT NULL, chu_ky TEXT NOT NULL, gia_goi REAL NOT NULL DEFAULT 0, uu_dai TEXT, anh_key TEXT, noi_bat INTEGER NOT NULL DEFAULT 0, noi_bat_at TEXT, created_by TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT, UNIQUE(ten_goi, chu_ky))"
  ).run();
  const cols = await env.DB.prepare("PRAGMA table_info(goi_cuoc)").all();
  const names = new Set((cols.results || []).map((c) => c.name));
  if (!names.has("noi_bat")) await env.DB.prepare("ALTER TABLE goi_cuoc ADD COLUMN noi_bat INTEGER NOT NULL DEFAULT 0").run();
  if (!names.has("noi_bat_at")) await env.DB.prepare("ALTER TABLE goi_cuoc ADD COLUMN noi_bat_at TEXT").run();
}
// ---- Cham soc diem ban: dot cham soc + log cham soc (kem anh dong dau) ----
async function ensureCareTables(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS dot_cham_soc (id INTEGER PRIMARY KEY AUTOINCREMENT, ten_dot TEXT NOT NULL, ghi_chu TEXT, nguoi_tao_id INTEGER, nguoi_tao_ten TEXT, created_at TEXT)"
  ).run();
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS cham_soc (id INTEGER PRIMARY KEY AUTOINCREMENT, dot_id INTEGER NOT NULL, pos_user_id INTEGER NOT NULL, caregiver_id INTEGER, caregiver_ten TEXT, thoi_gian TEXT, lat REAL, lng REAL, khoang_cach_m REAL, anh_key TEXT, anh_thoi_gian TEXT, ghi_chu TEXT, y_kien TEXT)"
  ).run();
  // Migration: bang cham_soc cu (truoc 11/11/2026) chua co cot y_kien
  const cols = await env.DB.prepare("PRAGMA table_info(cham_soc)").all();
  const names = new Set((cols.results || []).map((c) => c.name));
  if (!names.has("y_kien")) await env.DB.prepare("ALTER TABLE cham_soc ADD COLUMN y_kien TEXT").run();
}

// ---- Quan ly ho so KH - yeu cau thay SIM (28/11/2026) ----
// 1 ho so = 1 lan gui form thay SIM kem anh (phieu, giay to, chan dung,
// cam ket, ho so khac, anh loi he thong). Anh luu R2 prefix kh-sim/,
// chi luu key trong bang; khac_keys/loi_keys la JSON array cac key.
async function ensureKhSimTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS kh_sim_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, so_thue_bao TEXT NOT NULL, ten_thue_bao TEXT NOT NULL, loai_giay_to TEXT NOT NULL, so_giay_to TEXT NOT NULL, ghi_chu TEXT NOT NULL, phieu_key TEXT, cccd_truoc_key TEXT, cccd_sau_key TEXT, chan_dung_key TEXT, cam_ket_key TEXT, khac_keys TEXT, loi_keys TEXT, ocr_trang_thai TEXT, ocr_so_doc TEXT, lat REAL, lng REAL, created_by INTEGER, created_by_ten TEXT, don_vi_id INTEGER, ma_hrm TEXT, don_vi_ten TEXT, created_at TEXT, updated_at TEXT, seri_sim_cu TEXT, seri_sim_moi TEXT, phoi_cu_key TEXT, phoi_moi_key TEXT, ccbs_key TEXT, xac_nhan INTEGER NOT NULL DEFAULT 0, needs_update INTEGER NOT NULL DEFAULT 0, esim INTEGER NOT NULL DEFAULT 0, trang_thai TEXT NOT NULL DEFAULT 'CHO_XU_LY', ket_qua_xu_ly TEXT, yeu_cau_ghi_chu TEXT, qr_esim_key TEXT, loai_kh TEXT NOT NULL DEFAULT 'KHCN', dkkd_key TEXT, ndd_truoc_key TEXT, ndd_sau_key TEXT, gioi_thieu_key TEXT, xac_nhan_key TEXT)"
  ).run();
  // Migration: bang cu (truoc 28/11/2026) chua co cot seri/phoi/xac nhan
  const cols = await env.DB.prepare("PRAGMA table_info(kh_sim_requests)").all();
  const names = new Set((cols.results || []).map((c) => c.name));
  if (!names.has("ma_hrm")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN ma_hrm TEXT").run();
  if (!names.has("don_vi_ten")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN don_vi_ten TEXT").run();
  if (!names.has("seri_sim_cu")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN seri_sim_cu TEXT").run();
  if (!names.has("seri_sim_moi")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN seri_sim_moi TEXT").run();
  if (!names.has("phoi_cu_key")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN phoi_cu_key TEXT").run();
  if (!names.has("phoi_moi_key")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN phoi_moi_key TEXT").run();
  if (!names.has("ccbs_key")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN ccbs_key TEXT").run();
  if (!names.has("xac_nhan")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN xac_nhan INTEGER NOT NULL DEFAULT 0").run();
  if (!names.has("needs_update")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN needs_update INTEGER NOT NULL DEFAULT 0").run();
  if (!names.has("esim")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN esim INTEGER NOT NULL DEFAULT 0").run();
  if (!names.has("updated_at")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN updated_at TEXT").run();
  if (!names.has("trang_thai")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN trang_thai TEXT NOT NULL DEFAULT 'CHO_XU_LY'").run();
  if (!names.has("ket_qua_xu_ly")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN ket_qua_xu_ly TEXT").run();
  if (!names.has("yeu_cau_ghi_chu")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN yeu_cau_ghi_chu TEXT").run();
  if (!names.has("qr_esim_key")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN qr_esim_key TEXT").run();
  if (!names.has("loai_kh")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN loai_kh TEXT NOT NULL DEFAULT 'KHCN'").run();
  if (!names.has("dkkd_key")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN dkkd_key TEXT").run();
  if (!names.has("ndd_truoc_key")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN ndd_truoc_key TEXT").run();
  if (!names.has("ndd_sau_key")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN ndd_sau_key TEXT").run();
  if (!names.has("gioi_thieu_key")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN gioi_thieu_key TEXT").run();
  if (!names.has("xac_nhan_key")) await env.DB.prepare("ALTER TABLE kh_sim_requests ADD COLUMN xac_nhan_key TEXT").run();
}

// ---- Quan ly ho so KH - yeu cau cap lai so di dong (28/11/2026) ----
// 1 phieu = 1 lan gui form cap lai so kem anh. Anh luu R2 prefix kh-caplai/.
// Trang thai: CHO_XU_LY (moi gui) -> CAN_CAP_NHAT (duyet yeu cau cap nhat,
// nguoi gui sua xong tro ve CHO_XU_LY) -> DA_XU_LY (duyet xu ly xong).
const KC_LY_DO = ["Khôi phục thuê bao chính chủ", "Cấp mới theo nhu cầu của KH"];
const KC_SMCS = ["Kho số thu hồi", "Kho TT08", "Kho THM của QNH", "Kho THM của tỉnh khác", "Kho số chung VNP", "Kho số của tỉnh khác", "Kho số kích hoạt sẵn", "Kho số KHCN cam kết", "Kho SIM của đại lý", "Kho SIM của chuỗi TGDĐ"];
const KC_LOAI_SO = ["Số không cam kết", "Số có cước cam kết"];
async function ensureKhCaplaiTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS kh_caplai_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, so_thue_bao TEXT NOT NULL, ten_kh TEXT NOT NULL, ngay_sinh TEXT NOT NULL, so_giay_to TEXT NOT NULL, ngay_can_huy TEXT NOT NULL, ly_do TEXT NOT NULL, trang_thai_smcs TEXT NOT NULL, loai_so TEXT, smcs_key TEXT, cccd_truoc_key TEXT, cccd_sau_key TEXT, phieu_key TEXT, cam_ket_key TEXT, phoi_cu_key TEXT, chan_dung_key TEXT, ghi_chu TEXT NOT NULL, user_ccbs TEXT NOT NULL, trang_thai TEXT NOT NULL DEFAULT 'CHO_XU_LY', yeu_cau_ghi_chu TEXT, ket_qua_xu_ly TEXT, created_by INTEGER, created_by_ten TEXT, ma_hrm TEXT, don_vi_id INTEGER, don_vi_ten TEXT, created_at TEXT, updated_at TEXT, ocr_trang_thai TEXT, ocr_ten_kh TEXT, ocr_ngay_sinh TEXT, ocr_so_doc TEXT)"
  ).run();
  // Migration: phieu cu (truoc khi co OCR) chua co 4 cot OCR
  const cols = await env.DB.prepare("PRAGMA table_info(kh_caplai_requests)").all();
  const names = new Set((cols.results || []).map((c) => c.name));
  if (!names.has("ocr_trang_thai")) await env.DB.prepare("ALTER TABLE kh_caplai_requests ADD COLUMN ocr_trang_thai TEXT").run();
  if (!names.has("ocr_ten_kh")) await env.DB.prepare("ALTER TABLE kh_caplai_requests ADD COLUMN ocr_ten_kh TEXT").run();
  if (!names.has("ocr_ngay_sinh")) await env.DB.prepare("ALTER TABLE kh_caplai_requests ADD COLUMN ocr_ngay_sinh TEXT").run();
  if (!names.has("ocr_so_doc")) await env.DB.prepare("ALTER TABLE kh_caplai_requests ADD COLUMN ocr_so_doc TEXT").run();
  if (!names.has("loai_so")) await env.DB.prepare("ALTER TABLE kh_caplai_requests ADD COLUMN loai_so TEXT").run();
}
async function putKhCaplaiFile(env, slot, file) {
  if (!env.ANH) throw new Error("Chua cau hinh R2 Object Storage (chua gan bucket ANH cho Worker)");
  const mime = file.type || "";
  if (!mime.startsWith("image/")) throw new Error("File " + slot + " phai la anh");
  if (file.size > 10 * 1024 * 1024) throw new Error("File " + slot + " vuot qua 10MB");
  const ext = mime === "image/jpeg" ? "jpg" : mime === "image/png" ? "png" : mime === "image/webp" ? "webp" : mime === "image/gif" ? "gif" : "";
  if (!ext) throw new Error("Dinh dang file " + slot + " khong duoc ho tro (chi nhan jpg, png, webp, gif)");
  const key = "kh-caplai/" + slot + "-" + Date.now() + "-" + Math.random().toString(36).slice(2, 8) + "." + ext;
  await env.ANH.put(key, await file.arrayBuffer(), { httpMetadata: { contentType: mime } });
  return key;
}
async function putKhSimFile(env, slot, file, allowPdf) {
  if (!env.ANH) throw new Error("Chua cau hinh R2 Object Storage (chua gan bucket ANH cho Worker)");
  const mime = file.type || "";
  const isImg = mime.startsWith("image/");
  const isPdf = mime === "application/pdf";
  if (!isImg && !(allowPdf && isPdf)) throw new Error("File " + slot + " phai la anh" + (allowPdf ? " hoac PDF" : ""));
  if (file.size > 10 * 1024 * 1024) throw new Error("File " + slot + " vuot qua 10MB");
  const ext = mime === "image/jpeg" ? "jpg" : mime === "image/png" ? "png" : mime === "image/webp" ? "webp" : mime === "image/gif" ? "gif" : mime === "application/pdf" ? "pdf" : "";
  if (!ext) throw new Error("Dinh dang file " + slot + " khong duoc ho tro (chi nhan jpg, png, webp, gif" + (allowPdf ? ", pdf" : "") + ")");
  const key = "kh-sim/" + slot + "-" + Date.now() + "-" + Math.random().toString(36).slice(2, 8) + "." + ext;
  await env.ANH.put(key, await file.arrayBuffer(), { httpMetadata: { contentType: mime } });
  return key;
}
// Kiem tra file truoc khi upload (tra ve thong bao loi hoac null): loi dinh
// dang/kich thuoc la loi nhap lieu (422), khong phai loi he thong (500).
async function ensureKhSimMauTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS kh_sim_templates (loai TEXT PRIMARY KEY, r2_key TEXT, ten_file TEXT, mime TEXT, updated_by INTEGER, updated_at TEXT)"
  ).run();
}
async function putKhSimMau(env, loai, file) {
  if (!env.ANH) throw new Error("Chua cau hinh R2 Object Storage (chua gan bucket ANH cho Worker)");
  const mime = file.type || "";
  const name = file.name || "";
  const ext0 = name.split(".").pop().toLowerCase();
  const okMime = mime === "application/pdf" || mime === "application/vnd.openxmlformats-officedocument.wordprocessingml.document" || mime === "application/msword" || ext0 === "pdf" || ext0 === "docx" || ext0 === "doc";
  if (!okMime) throw new Error("Mau phieu chi nhan file PDF hoac Docx");
  if (file.size > 10 * 1024 * 1024) throw new Error("File mau vuot qua 10MB");
  const ext = (mime === "application/pdf" || ext0 === "pdf") ? "pdf" : "docx";
  const key = "kh-sim/mau/" + loai + "-" + Date.now() + "." + ext;
  await env.ANH.put(key, await file.arrayBuffer(), { httpMetadata: { contentType: mime || (ext === "pdf" ? "application/pdf" : "application/vnd.openxmlformats-officedocument.wordprocessingml.document") } });
  return key;
}
function khSimFileError(slot, file, allowPdf) {
  if (!file || !file.size) return null;
  const mime = file.type || "";
  const okMime = mime.startsWith("image/") || (allowPdf && mime === "application/pdf");
  if (!okMime) return "File " + slot + " phai la anh" + (allowPdf ? " hoac PDF" : "");
  if (file.size > 10 * 1024 * 1024) return "File " + slot + " vuot qua 10MB";
  const okExt = ["image/jpeg", "image/png", "image/webp", "image/gif"].includes(mime) || (allowPdf && mime === "application/pdf");
  if (!okExt) return "Dinh dang file " + slot + " khong duoc ho tro (chi nhan jpg, png, webp, gif" + (allowPdf ? ", pdf" : "") + ")";
  return null;
}


// ---- Ho so KH yeu cau cap nhat TTTB (28/11/2026) ----
async function ensureKhCaplaiMauTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS kh_caplai_templates (loai TEXT PRIMARY KEY, r2_key TEXT, ten_file TEXT, mime TEXT, updated_by INTEGER, updated_at TEXT)"
  ).run();
}
async function putKhCaplaiMau(env, loai, file) {
  if (!env.ANH) throw new Error("Chua cau hinh R2 Object Storage (chua gan bucket ANH cho Worker)");
  const mime = file.type || "";
  const name = file.name || "";
  const ext0 = name.split(".").pop().toLowerCase();
  const okMime = mime === "application/pdf" || mime === "application/vnd.openxmlformats-officedocument.wordprocessingml.document" || mime === "application/msword" || ext0 === "pdf" || ext0 === "docx" || ext0 === "doc";
  if (!okMime) throw new Error("Mau phieu chi nhan file PDF hoac Docx");
  if (file.size > 10 * 1024 * 1024) throw new Error("File mau vuot qua 10MB");
  const ext = (mime === "application/pdf" || ext0 === "pdf") ? "pdf" : "docx";
  const key = "kh-caplai/mau/" + loai + "-" + Date.now() + "." + ext;
  await env.ANH.put(key, await file.arrayBuffer(), { httpMetadata: { contentType: mime || (ext === "pdf" ? "application/pdf" : "application/vnd.openxmlformats-officedocument.wordprocessingml.document") } });
  return key;
}
// 1 phieu = 1 lan gui form cap nhat TTTB kem anh. Anh luu R2 prefix kh-tttb/.
// Trang thai phe duyet: CHO_DUYET (moi gui) -> DA_DUYET (duyet hop le) /
// HUY_DUYET (huy duyet = khong hop le, kem ly do; nguoi gui sua xong tro
// ve CHO_DUYET). Mau phieu / mau cam ket do admin upload, luu R2 prefix
// kh-tttb/mau/ + bang kh_tttb_templates.
const KT_DOC_TYPES = ["CCCD", "HO_CHIEU", "VNEID"];
const KT_MAU_LOAI = ["phieu", "camket"];
async function ensureKhTttbTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS kh_tttb_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, so_thue_bao TEXT NOT NULL, ten_thue_bao TEXT NOT NULL, loai_giay_to TEXT NOT NULL, so_giay_to TEXT NOT NULL, ngay_sinh TEXT NOT NULL, phieu_key TEXT, cam_ket_key TEXT, cccd_truoc_key TEXT, cccd_sau_key TEXT, chan_dung_key TEXT, phoi_cu_key TEXT, khac_keys TEXT, ghi_chu TEXT NOT NULL, ocr_trang_thai TEXT, ocr_ten_kh TEXT, ocr_ngay_sinh TEXT, ocr_so_doc TEXT, trang_thai TEXT NOT NULL DEFAULT 'CHO_DUYET', ly_do_huy TEXT, created_by INTEGER, created_by_ten TEXT, ma_hrm TEXT, don_vi_id INTEGER, don_vi_ten TEXT, created_at TEXT, updated_at TEXT)"
  ).run();
}
async function ensureKhTttbMauTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS kh_tttb_templates (loai TEXT PRIMARY KEY, r2_key TEXT, ten_file TEXT, mime TEXT, updated_by INTEGER, updated_at TEXT)"
  ).run();
}
async function putKhTttbFile(env, slot, file, allowPdf) {
  if (!env.ANH) throw new Error("Chua cau hinh R2 Object Storage (chua gan bucket ANH cho Worker)");
  const mime = file.type || "";
  const isImg = mime.startsWith("image/");
  const isPdf = mime === "application/pdf";
  if (!isImg && !(allowPdf && isPdf)) throw new Error("File " + slot + " phai la anh" + (allowPdf ? " hoac PDF" : ""));
  if (file.size > 10 * 1024 * 1024) throw new Error("File " + slot + " vuot qua 10MB");
  const ext = mime === "image/jpeg" ? "jpg" : mime === "image/png" ? "png" : mime === "image/webp" ? "webp" : mime === "image/gif" ? "gif" : mime === "application/pdf" ? "pdf" : "";
  if (!ext) throw new Error("Dinh dang file " + slot + " khong duoc ho tro (chi nhan jpg, png, webp, gif" + (allowPdf ? ", pdf" : "") + ")");
  const key = "kh-tttb/" + slot + "-" + Date.now() + "-" + Math.random().toString(36).slice(2, 8) + "." + ext;
  await env.ANH.put(key, await file.arrayBuffer(), { httpMetadata: { contentType: mime } });
  return key;
}
async function putKhTttbMau(env, loai, file) {
  if (!env.ANH) throw new Error("Chua cau hinh R2 Object Storage (chua gan bucket ANH cho Worker)");
  const mime = file.type || "";
  const name = file.name || "";
  const ext0 = name.split(".").pop().toLowerCase();
  const okMime = mime === "application/pdf" || mime === "application/vnd.openxmlformats-officedocument.wordprocessingml.document" || mime === "application/msword" || ext0 === "pdf" || ext0 === "docx" || ext0 === "doc";
  if (!okMime) throw new Error("Mau phieu chi nhan file PDF hoac Docx");
  if (file.size > 10 * 1024 * 1024) throw new Error("File mau vuot qua 10MB");
  const ext = (mime === "application/pdf" || ext0 === "pdf") ? "pdf" : "docx";
  const key = "kh-tttb/mau/" + loai + "-" + Date.now() + "." + ext;
  await env.ANH.put(key, await file.arrayBuffer(), { httpMetadata: { contentType: mime || (ext === "pdf" ? "application/pdf" : "application/vnd.openxmlformats-officedocument.wordprocessingml.document") } });
  return key;
}

// Ho so KH yeu cau dang ky goi cuoc / nang / ha / huy goi — chi luu tru
// + tra cuu, KHONG co quy trinh duyet. Anh phieu luu R2 prefix kh-goi/.
const KG_GIAO_DICH = ["Đăng ký mới", "Nâng gói", "Hạ gói", "Hủy gói"];
async function ensureKhGoiTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS kh_goi_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, so_thue_bao TEXT NOT NULL, giao_dich TEXT NOT NULL, goi_cu TEXT, goi_moi TEXT, phieu_key TEXT, ghi_chu TEXT NOT NULL, created_by INTEGER, created_by_ten TEXT, ma_hrm TEXT, don_vi_id INTEGER, don_vi_ten TEXT, created_at TEXT, updated_at TEXT)"
  ).run();
}
async function putKhGoiFile(env, slot, file) {
  if (!env.ANH) throw new Error("Chua cau hinh R2 Object Storage (chua gan bucket ANH cho Worker)");
  const mime = file.type || "";
  const isImg = mime.startsWith("image/");
  if (!isImg) throw new Error("File " + slot + " phai la anh");
  if (file.size > 10 * 1024 * 1024) throw new Error("File " + slot + " vuot qua 10MB");
  const ext = mime === "image/jpeg" ? "jpg" : mime === "image/png" ? "png" : mime === "image/webp" ? "webp" : mime === "image/gif" ? "gif" : "";
  if (!ext) throw new Error("Dinh dang file " + slot + " khong duoc ho tro (chi nhan jpg, png, webp, gif)");
  const key = "kh-goi/" + slot + "-" + Date.now() + "-" + Math.random().toString(36).slice(2, 8) + "." + ext;
  await env.ANH.put(key, await file.arrayBuffer(), { httpMetadata: { contentType: mime } });
  return key;
}
async function ensureKhGoiMauTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS kh_goi_templates (loai TEXT PRIMARY KEY, r2_key TEXT, ten_file TEXT, mime TEXT, updated_by INTEGER, updated_at TEXT)"
  ).run();
}
async function putKhGoiMau(env, loai, file) {
  if (!env.ANH) throw new Error("Chua cau hinh R2 Object Storage (chua gan bucket ANH cho Worker)");
  const mime = file.type || "";
  const name = file.name || "";
  const ext0 = name.split(".").pop().toLowerCase();
  const okMime = mime === "application/pdf" || mime === "application/vnd.openxmlformats-officedocument.wordprocessingml.document" || mime === "application/msword" || ext0 === "pdf" || ext0 === "docx" || ext0 === "doc";
  if (!okMime) throw new Error("Mau phieu chi nhan file PDF hoac Docx");
  if (file.size > 10 * 1024 * 1024) throw new Error("File mau vuot qua 10MB");
  const ext = (mime === "application/pdf" || ext0 === "pdf") ? "pdf" : "docx";
  const key = "kh-goi/mau/" + loai + "-" + Date.now() + "." + ext;
  await env.ANH.put(key, await file.arrayBuffer(), { httpMetadata: { contentType: mime || (ext === "pdf" ? "application/pdf" : "application/vnd.openxmlformats-officedocument.wordprocessingml.document") } });
  return key;
}
// Ho so yeu cau huy Home Combo: luu tru + tra cuu + duyet (xu ly / tra
// lai phieu). Anh phieu luu R2 prefix kh-huycombo/.
async function ensureKhHuyComboTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS kh_huycombo_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, account_fibervnn TEXT NOT NULL, sdt_chu_nhom TEXT NOT NULL, ten_goi_cuoc TEXT NOT NULL, ngay_ket_goi TEXT NOT NULL, noi_dung_de_nghi TEXT NOT NULL, phieu_key TEXT, trang_thai TEXT NOT NULL DEFAULT 'CHO_XU_LY', tra_lai_ghi_chu TEXT, ket_qua_xu_ly TEXT, created_by INTEGER, created_by_ten TEXT, ma_hrm TEXT, don_vi_id INTEGER, don_vi_ten TEXT, created_at TEXT, updated_at TEXT)"
  ).run();
}
async function putKhHuyComboFile(env, slot, file) {
  if (!env.ANH) throw new Error("Chua cau hinh R2 Object Storage (chua gan bucket ANH cho Worker)");
  const mime = file.type || "";
  const isImg = mime.startsWith("image/");
  if (!isImg) throw new Error("File " + slot + " phai la anh");
  if (file.size > 10 * 1024 * 1024) throw new Error("File " + slot + " vuot qua 10MB");
  const ext = mime === "image/jpeg" ? "jpg" : mime === "image/png" ? "png" : mime === "image/webp" ? "webp" : mime === "image/gif" ? "gif" : "";
  if (!ext) throw new Error("Dinh dang file " + slot + " khong duoc ho tro (chi nhan jpg, png, webp, gif)");
  const key = "kh-huycombo/" + slot + "-" + Date.now() + "-" + Math.random().toString(36).slice(2, 8) + "." + ext;
  await env.ANH.put(key, await file.arrayBuffer(), { httpMetadata: { contentType: mime } });
  return key;
}

// Ho so de nghi gan WL MyVNPT (08/12/2026): luu tru + tra cuu + duyet
// (yeu cau cap nhat lai / xu ly). Anh luu R2 prefix kh-wl/.
// Danh sach so thue bao WL: cac so cach nhau bang dau phay; moi so phai
// du 10 chu so, bat dau bang 0. Tra { nums: [...da chuan hoa], bad: [...] }.
// (Doi form 08/12/2026: bo o SDT don le, thay bang danh sach so.)
function kwParseDsSdt(raw) {
  const nums = [], bad = [];
  String(raw || "").split(",").forEach((p) => {
    const t = p.trim();
    if (!t) return;
    const s = t.replace(/\D/g, "");
    if (/^0\d{9}$/.test(s)) nums.push(s);
    else bad.push(t);
  });
  return { nums, bad };
}
async function ensureKhWlTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS kh_wl_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, so_thue_bao TEXT, ten_thue_bao TEXT, so_giay_to TEXT, ngay_hoa_mang TEXT, ho_ten_nvkd TEXT, ma_hrm_nvkd TEXT, ds_so_thue_bao TEXT, ghi_chu TEXT, ccbs_key TEXT, phieu_key TEXT, cam_ket INTEGER NOT NULL DEFAULT 0, needs_update INTEGER NOT NULL DEFAULT 0, trang_thai TEXT NOT NULL DEFAULT 'CHO_XU_LY', ket_qua_xu_ly TEXT, yeu_cau_ghi_chu TEXT, created_by INTEGER, created_by_ten TEXT, ma_hrm TEXT, don_vi_id INTEGER, don_vi_ten TEXT, created_at TEXT, updated_at TEXT)"
  ).run();
  const cols = await env.DB.prepare("PRAGMA table_info(kh_wl_requests)").all();
  const names = new Set((cols.results || []).map((c) => c.name));
  if (!names.has("cam_ket")) await env.DB.prepare("ALTER TABLE kh_wl_requests ADD COLUMN cam_ket INTEGER NOT NULL DEFAULT 0").run();
  if (!names.has("needs_update")) await env.DB.prepare("ALTER TABLE kh_wl_requests ADD COLUMN needs_update INTEGER NOT NULL DEFAULT 0").run();
  if (!names.has("yeu_cau_ghi_chu")) await env.DB.prepare("ALTER TABLE kh_wl_requests ADD COLUMN yeu_cau_ghi_chu TEXT").run();
  if (!names.has("ket_qua_xu_ly")) await env.DB.prepare("ALTER TABLE kh_wl_requests ADD COLUMN ket_qua_xu_ly TEXT").run();
  if (!names.has("ho_ten_nvkd")) await env.DB.prepare("ALTER TABLE kh_wl_requests ADD COLUMN ho_ten_nvkd TEXT").run();
  if (!names.has("ma_hrm_nvkd")) await env.DB.prepare("ALTER TABLE kh_wl_requests ADD COLUMN ma_hrm_nvkd TEXT").run();
  if (!names.has("ds_so_thue_bao")) await env.DB.prepare("ALTER TABLE kh_wl_requests ADD COLUMN ds_so_thue_bao TEXT").run();
}
async function putKhWlFile(env, slot, file) {
  if (!env.ANH) throw new Error("Chua cau hinh R2 Object Storage (chua gan bucket ANH cho Worker)");
  const mime = file.type || "";
  const isImg = mime.startsWith("image/");
  if (!isImg) throw new Error("File " + slot + " phai la anh");
  if (file.size > 10 * 1024 * 1024) throw new Error("File " + slot + " vuot qua 10MB");
  const ext = mime === "image/jpeg" ? "jpg" : mime === "image/png" ? "png" : mime === "image/webp" ? "webp" : mime === "image/gif" ? "gif" : "";
  if (!ext) throw new Error("Dinh dang file " + slot + " khong duoc ho tro (chi nhan jpg, png, webp, gif)");
  const key = "kh-wl/" + slot + "-" + Date.now() + "-" + Math.random().toString(36).slice(2, 8) + "." + ext;
  await env.ANH.put(key, await file.arrayBuffer(), { httpMetadata: { contentType: mime } });
  return key;
}
async function ensureKhWlMauTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS kh_wl_templates (loai TEXT PRIMARY KEY, r2_key TEXT, ten_file TEXT, mime TEXT, updated_by INTEGER, updated_at TEXT)"
  ).run();
}
async function putKhWlMau(env, loai, file) {
  if (!env.ANH) throw new Error("Chua cau hinh R2 Object Storage (chua gan bucket ANH cho Worker)");
  const mime = file.type || "";
  const name = file.name || "";
  const ext0 = name.split(".").pop().toLowerCase();
  const okMime = mime === "application/pdf" || mime === "application/vnd.openxmlformats-officedocument.wordprocessingml.document" || mime === "application/msword" || ext0 === "pdf" || ext0 === "docx" || ext0 === "doc";
  if (!okMime) throw new Error("Mau phieu chi nhan file PDF hoac Docx");
  if (file.size > 10 * 1024 * 1024) throw new Error("File mau vuot qua 10MB");
  const ext = (mime === "application/pdf" || ext0 === "pdf") ? "pdf" : "docx";
  const key = "kh-wl/mau/" + loai + "-" + Date.now() + "." + ext;
  await env.ANH.put(key, await file.arrayBuffer(), { httpMetadata: { contentType: mime || (ext === "pdf" ? "application/pdf" : "application/vnd.openxmlformats-officedocument.wordprocessingml.document") } });
  return key;
}

// ==== PUSH CRYPTO (pure, testable) ====
// Push notification Web Push / VAPID cho phieu ho so KH moi.
// Khoa VAPID tu sinh 1 lan, luu D1 (bang app_config) — KHONG de khoa
// rieng trong worker.js vi file nay duoc dang cong khai tren GitHub Pages.
async function ensurePushTables(env) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS app_config (key TEXT PRIMARY KEY, value TEXT)").run();
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS push_subscriptions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, endpoint TEXT UNIQUE, p256dh TEXT, auth TEXT, created_at TEXT)").run();
}
function pushB64url(bytes) {
  let s = "";
  const b = new Uint8Array(bytes);
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function pushB64urlDecode(str) {
  const s = String(str || "").replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(s + "=".repeat((4 - (s.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function pushHkdfExtract(salt, ikm) {
  const k = await crypto.subtle.importKey("raw", salt, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, ikm));
}
async function pushHkdfExpand(prk, info, len) {
  const k = await crypto.subtle.importKey("raw", prk, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const msg = new Uint8Array(info.length + 1);
  msg.set(info, 0); msg[info.length] = 1;
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, msg)).slice(0, len);
}
async function pushHkdf(salt, ikm, info, len) {
  return pushHkdfExpand(await pushHkdfExtract(salt, ikm), info, len);
}
// Ma hoa payload theo RFC 8291 (aes128gcm) — doi chieu tung byte voi thu
// vien web-push (http_ece). opts chi dung de kiem thu: { salt, localPair }
// de ciphertext lap lai duoc.
async function pushEncrypt(sub, payloadText, opts) {
  const clientPub = pushB64urlDecode(sub.p256dh);
  const auth = pushB64urlDecode(sub.auth);
  const salt = (opts && opts.salt) || crypto.getRandomValues(new Uint8Array(16));
  const localPair = (opts && opts.localPair) || await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const localPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", localPair.publicKey));
  const clientKey = await crypto.subtle.importKey("raw", clientPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: clientKey }, localPair.privateKey, 256));
  const te = new TextEncoder();
  const concat = (...parts) => { let n = 0; for (const p of parts) n += p.length; const out = new Uint8Array(n); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
  // Buoc 1 (RFC 8291 3.3): secret = HKDF(auth, shared, "WebPush: info\0" + clientPub + localPubRaw, 32)
  const secret = await pushHkdf(auth, shared, concat(te.encode("WebPush: info"), new Uint8Array([0]), clientPub, localPubRaw), 32);
  // Buoc 2: prk = HKDF-Extract(salt, secret); cek/nonce = HKDF-Expand(prk, label\0, len)
  const prk = await pushHkdfExtract(salt, secret);
  const cek = await pushHkdfExpand(prk, te.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await pushHkdfExpand(prk, te.encode("Content-Encoding: nonce\0"), 12);
  const aesKey = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const plain = concat(te.encode(payloadText), new Uint8Array([2]));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aesKey, plain));
  const rs = new Uint8Array([0, 0, 0x10, 0x00]); // 4096
  return { body: concat(salt, rs, new Uint8Array([localPubRaw.length]), localPubRaw, ct) };
}
// ==== /PUSH CRYPTO ====
async function getVapidKeys(env) {
  await ensurePushTables(env);
  const row = await env.DB.prepare("SELECT value FROM app_config WHERE key = 'vapid_private_jwk'").first();
  const pubRow = await env.DB.prepare("SELECT value FROM app_config WHERE key = 'vapid_public_key'").first();
  if (row && row.value && pubRow && pubRow.value) return { privateJwk: JSON.parse(row.value), publicKey: pubRow.value };
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const rawPub = await crypto.subtle.exportKey("raw", pair.publicKey);
  const publicKey = pushB64url(rawPub);
  await env.DB.prepare("INSERT INTO app_config (key, value) VALUES ('vapid_private_jwk', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(JSON.stringify(jwk)).run();
  await env.DB.prepare("INSERT INTO app_config (key, value) VALUES ('vapid_public_key', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(publicKey).run();
  return { privateJwk: jwk, publicKey };
}
async function vapidJwt(env, audience, keys) {
  const k = keys || await getVapidKeys(env);
  const key = await crypto.subtle.importKey("jwk", k.privateJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const now = Math.floor(Date.now() / 1000);
  const header = pushB64url(new TextEncoder().encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const payload = pushB64url(new TextEncoder().encode(JSON.stringify({ aud: audience, exp: now + 12 * 3600, sub: "mailto:khoso@vnpt-quangninh.vn" })));
  const data = new TextEncoder().encode(header + "." + payload);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, data);
  return { jwt: header + "." + payload + "." + pushB64url(sig), publicKey: k.publicKey };
}
async function sendPushToSub(env, sub, payloadText, keys) {
  const k = keys || await getVapidKeys(env);
  const audience = new URL(sub.endpoint).origin;
  const { jwt, publicKey } = await vapidJwt(env, audience, k);
  const { body } = await pushEncrypt(sub, payloadText);
  const res = await fetch(sub.endpoint, {
    method: "POST",
    headers: { "Content-Encoding": "aes128gcm", "Authorization": "vapid t=" + jwt + ", k=" + publicKey, "TTL": "86400" },
    body,
  });
  if (res.status === 404 || res.status === 410) {
    await env.DB.prepare("DELETE FROM push_subscriptions WHERE endpoint = ?").bind(sub.endpoint).run();
  }
  return res.status;
}
// Gui thong bao phieu KH moi cho nguoi duyet (admin/subadmin hoac duoc
// tick "Duyet muc Quan ly ho so KH") da dang ky nhan thong bao; khong gui
// cho chinh nguoi tao phieu. Khong bao gio nem loi ra ngoai.
async function notifyKhNew(env, ctx, n) {
  try {
    await ensurePushTables(env);
    const res = await env.DB.prepare("SELECT s.endpoint, s.p256dh, s.auth FROM push_subscriptions s JOIN nguoi_dung u ON u.id = s.user_id WHERE (u.role IN ('admin','subadmin') OR u.can_duyet_khoso = 1) AND s.user_id != ?").bind(n.creatorId || 0).all();
    const subs = res.results || [];
    if (!subs.length) return;
    const keys = await getVapidKeys(env);
    const payload = JSON.stringify({ title: n.title, body: n.body, url: n.url || "/", tag: "khoso" });
    const sends = subs.map((s) => sendPushToSub(env, s, payload, keys).catch((e) => console.log("sendPush loi: " + (e && e.message))));
    const p = Promise.allSettled(sends);
    if (ctx && ctx.waitUntil) ctx.waitUntil(p);
    else await p;
  } catch (e) { console.log("notifyKhNew loi: " + (e && e.message)); }
}
async function ensureThuVienTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS thu_vien_bieu_mau (id INTEGER PRIMARY KEY AUTOINCREMENT, loai TEXT NOT NULL, ma TEXT NOT NULL, ten TEXT NOT NULL, r2_key TEXT, ten_file TEXT, mime TEXT, kich_thuoc INTEGER, created_by INTEGER, created_at TEXT, updated_at TEXT, UNIQUE(loai, ma))"
  ).run();
}
async function putThuVienFile(env, loai, file) {
  if (!env.ANH) throw new Error("Chua cau hinh R2 Object Storage (chua gan bucket ANH cho Worker)");
  const mime = file.type || "";
  const name = file.name || "";
  const ext0 = name.split(".").pop().toLowerCase();
  if (!["pdf", "docx", "doc", "xlsx", "xls"].includes(ext0)) throw new Error("Mau bieu chi nhan file PDF, Word hoac Excel");
  if (file.size > 10 * 1024 * 1024) throw new Error("File mau bieu vuot qua 10MB");
  const key = "thu-vien/" + loai + "-" + Date.now() + "." + ext0;
  await env.ANH.put(key, await file.arrayBuffer(), { httpMetadata: { contentType: mime || "application/octet-stream" } });
  return key;
}

// ---- Dong bo du lieu tu Google Sheet (module 5.10) ----
// Bang cau hinh dong bo: 1 dong / 1 mon du lieu (SMCS, TNTTTB + 9 loai
// TTCSKH). Moi mon luu link sheet cong khai + vung lay du lieu + map cot.
async function ensureGsheetConfig(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS gsheet_sync_config (data_key TEXT PRIMARY KEY, sheet_url TEXT, gid TEXT, start_col TEXT, start_row INTEGER, end_col TEXT, end_row INTEGER, col_map TEXT, updated_at TEXT, last_sync_at TEXT, last_sync_rows INTEGER, last_sync_status TEXT, last_sync_msg TEXT)"
  ).run();
}

// Tach ID + gid tu link Google Sheet (gid o fragment #gid=... hoac query
// ?gid=...; mac dinh gid=0 la tab dau tien).
function parseSheetLink(url) {
  const m = String(url || "").match(/\/d\/([A-Za-z0-9_-]+)/);
  if (!m) throw new Error("Link Google Sheet khong hop le — khong tim thay ID bang tinh trong link. Hay dan dung link chia se cua Google Sheet.");
  let gid = "0";
  const frag = String(url).match(/[#?&]gid=(\d+)/);
  if (frag) gid = frag[1];
  return { id: m[1], gid };
}

// Chuyen tham chieu cot ve chi so 0-based: "A" -> 0, "Z" -> 25, "AA" -> 26;
// so "1" -> 0 (1-based). Tra null khi rong/khong hop le.
function colRefToIndex(ref) {
  const s = String(ref == null ? "" : ref).trim().toUpperCase();
  if (!s) return null;
  if (/^[A-Z]+$/.test(s)) {
    let n = 0;
    for (const ch of s) n = n * 26 + (ch.charCodeAt(0) - 64);
    return n - 1;
  }
  if (/^\d+$/.test(s)) {
    const n = parseInt(s, 10);
    return n >= 1 ? n - 1 : null;
  }
  return null;
}

// Parser CSV: xu ly field trong dau ngoac kep, "" thoat, phay/xuong dong trong
// ngoac kep, CRLF, BOM dau file. Tra mang cac dong (moi dong la mang chuoi).
function parseGsheetCsv(text) {
  let s = String(text || "");
  if (s.charCodeAt(0) === 0xfeff) s = s.slice(1);
  const rows = [];
  let row = [], field = "", inQ = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inQ) {
      if (c === '"') {
        if (s[i + 1] === '"') { field += '"'; i++; }
        else inQ = false;
      } else field += c;
    } else if (c === '"') {
      if (field === "") inQ = true; else field += c;
    } else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\r") { /* bo qua, \n sau se ket thuc dong */ }
    else if (c === "\n") { row.push(field); field = ""; rows.push(row); row = []; }
    else field += c;
  }
  if (field !== "" || row.length) { row.push(field); rows.push(row); }
  return rows;
}

// Chuan hoa tieu de cot de tu map: bo dau, viet thuong, bo ky tu khac chu/so.
function normGsheetHeader(s) {
  return String(s == null ? "" : s).normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d").replace(/Đ/g, "D").toLowerCase().replace(/[^a-z0-9]/g, "");
}

// Goi y map cot: tieu de sheet (da chuan hoa) khop voi ten cot DB hoac nhan
// cot. Tra { "0": "so_thue_bao", ... } — key la index cot trong vung (0-based).
function suggestGsheetMap(headers, columns) {
  const byKey = new Map(), byLabel = new Map();
  for (const [key, , label] of columns) {
    const nk = normGsheetHeader(key);
    if (!byKey.has(nk)) byKey.set(nk, key);
    const nl = normGsheetHeader(label);
    if (nl && !byLabel.has(nl)) byLabel.set(nl, key);
  }
  const used = new Set(), map = {};
  headers.forEach((h, i) => {
    const nh = normGsheetHeader(h);
    if (!nh) return;
    const hit = byKey.get(nh) || byLabel.get(nh);
    if (hit && !used.has(hit)) { used.add(hit); map[String(i)] = hit; }
  });
  return map;
}

// Kiem tra dinh dang vung lay du lieu (khong can biet kich thuoc sheet):
// tra cac chi so 0-based (null = lay tu dau/den het). Nem loi khi sai.
function parseGsheetRange(cfg) {
  const sc = colRefToIndex(cfg.start_col);
  const ec = colRefToIndex(cfg.end_col);
  const hasSr = cfg.start_row != null && cfg.start_row !== "";
  const hasEr = cfg.end_row != null && cfg.end_row !== "";
  const sr = hasSr ? Number(cfg.start_row) - 1 : null;
  const er = hasEr ? Number(cfg.end_row) - 1 : null;
  if (cfg.start_col != null && cfg.start_col !== "" && sc === null) throw new Error("Cot bat dau khong hop le (nhap chu cot VD: A, hoac so VD: 1)");
  if (cfg.end_col != null && cfg.end_col !== "" && ec === null) throw new Error("Cot ket thuc khong hop le (nhap chu cot VD: Z, hoac so VD: 26)");
  if (hasSr && (!Number.isInteger(Number(cfg.start_row)) || sr < 0)) throw new Error("Dong bat dau khong hop le (phai la so nguyen >= 1)");
  if (hasEr && (!Number.isInteger(Number(cfg.end_row)) || er < 0)) throw new Error("Dong ket thuc khong hop le (phai la so nguyen >= 1)");
  if (sr != null && er != null && sr > er) throw new Error("Dong bat dau lon hon dong ket thuc");
  if (sc != null && ec != null && sc > ec) throw new Error("Cot bat dau lon hon cot ket thuc");
  return { sc, sr, ec, er };
}

// Ap vung lay du lieu len luoi CSV: dong dau cua vung la tieu de.
// Tra {headers, rows, totalRows, totalCols}. End vuot qua sheet thi kep lai.
function applyGsheetRange(grid, cfg) {
  const totalRows = grid.length;
  const totalCols = grid.reduce((m, r) => Math.max(m, r.length), 0);
  if (totalRows === 0) throw new Error("Sheet khong co du lieu");
  const { sc, sr, ec, er } = parseGsheetRange(cfg);
  const c0 = sc == null ? 0 : sc;
  const c1 = ec == null ? totalCols - 1 : Math.min(ec, totalCols - 1);
  const r0 = sr == null ? 0 : sr;
  const r1 = er == null ? totalRows - 1 : Math.min(er, totalRows - 1);
  if (r0 >= totalRows) throw new Error("Dong bat dau (" + (r0 + 1) + ") vuot qua so dong cua sheet (" + totalRows + " dong)");
  if (c0 >= totalCols) throw new Error("Cot bat dau vuot qua so cot cua sheet (" + totalCols + " cot)");
  if (r0 > r1) throw new Error("Dong bat dau lon hon dong ket thuc (sau khi kep theo kich thuoc sheet)");
  if (c0 > c1) throw new Error("Cot bat dau lon hon cot ket thuc (sau khi kep theo kich thuoc sheet)");
  const slice = (r) => {
    const out = [];
    for (let c = c0; c <= c1; c++) out.push(r[c] == null ? "" : String(r[c]));
    return out;
  };
  const headers = slice(grid[r0]);
  const rows = [];
  for (let r = r0 + 1; r <= r1; r++) rows.push(slice(grid[r]));
  return { headers, rows, totalRows: rows.length, totalCols: c1 - c0 + 1 };
}

// Tai sheet cong khai ve dang luoi: thu export CSV truoc, neu that bai thi
// fallback gviz JSON (khong can Publish to web, chi can link cong khai).
// Loi tra ve thong bao ro rang cho admin kiem tra quyen chia se.
async function fetchSheetGrid(sheetUrl, gidOverride) {
  const { id, gid } = parseSheetLink(sheetUrl);
  const g = gidOverride != null && String(gidOverride) !== "" ? String(gidOverride) : gid;
  const csvUrl = "https://docs.google.com/spreadsheets/d/" + id + "/export?format=csv&gid=" + encodeURIComponent(g);
  let csvErr = null;
  try {
    const res = await fetch(csvUrl, { redirect: "follow" });
    const text = await res.text();
    if (res.ok && text && !text.trimStart().startsWith("<")) return parseGsheetCsv(text);
    csvErr = "HTTP " + res.status;
  } catch (e) { csvErr = e && e.message ? e.message : String(e); }
  try {
    const res = await fetch("https://docs.google.com/spreadsheets/d/" + id + "/gviz/tq?tqx=out:json&gid=" + encodeURIComponent(g), { redirect: "follow" });
    const text = await res.text();
    const m = text.match(/google\.visualization\.Query\.setResponse\(([\s\S]*)\)\s*;?\s*$/);
    if (res.ok && m) {
      const j = JSON.parse(m[1]);
      if (j && j.status === "ok" && j.table && Array.isArray(j.table.rows)) {
        const ncols = (j.table.cols || []).length;
        return j.table.rows.map((r) => {
          const cells = (r && r.c) || [];
          const out = [];
          for (let i = 0; i < ncols; i++) {
            const cell = cells[i];
            out.push(cell == null ? "" : (cell.v != null ? String(cell.v) : (cell.f != null ? String(cell.f) : "")));
          }
          return out;
        });
      }
    }
  } catch (e2) { /* roi xuong loi chung ben duoi */ }
  throw new Error("Khong tai duoc Google Sheet (" + (csvErr || "khong ro nguyen nhan") + "). Hay kiem tra: link dung va sheet da chia se o che do 'Bat ky ai co duong lien ket deu co the xem'.");
}

async function uploadPackageImage(env, pkgId, file) {
  if (!env.ANH) throw new Error("Chua cau hinh R2 Object Storage (chua gan bucket ANH cho Worker). Xem huong dan cau hinh R2 trong module Danh muc goi cuoc.");
  const mime = file.type || "";
  if (!mime.startsWith("image/")) throw new Error("File anh phai la dinh dang anh (jpg, png, webp, gif)");
  if (file.size > 10 * 1024 * 1024) throw new Error("Anh vuot qua 10MB. Hay nen anh nho hon roi thu lai.");
  const ext = mime === "image/jpeg" ? "jpg" : mime === "image/png" ? "png" : mime === "image/webp" ? "webp" : mime === "image/gif" ? "gif" : "";
  if (!ext) throw new Error("Dinh dang anh khong duoc ho tro (chi nhan jpg, png, webp, gif)");
  const key = "goi-cuoc/" + pkgId + "-" + Date.now() + "." + ext;
  await env.ANH.put(key, await file.arrayBuffer(), { httpMetadata: { contentType: mime } });
  return key;
}
async function readPackageForm(request) {
  const ct = request.headers.get("content-type") || "";
  if (ct.includes("multipart/form-data")) {
    const fd = await request.formData();
    const file = fd.get("anh");
    return {
      ten_goi: toText(fd.get("ten_goi")),
      chu_ky: toText(fd.get("chu_ky")),
      gia_goi: Number(fd.get("gia_goi")) || 0,
      uu_dai: toText(fd.get("uu_dai")),
      file: file && file.size > 0 ? file : null,
    };
  }
  const b = await readBody(request);
  return { ten_goi: toText(b.ten_goi), chu_ky: toText(b.chu_ky), gia_goi: Number(b.gia_goi) || 0, uu_dai: toText(b.uu_dai), file: null };
}

// ---------------------------------------------------------------------------
// Xu ly chinh
// ---------------------------------------------------------------------------
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = request.method;

    if (method === "OPTIONS") {
      return new Response(null, {
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization",
        },
      });
    }
    if (!env.DB) return err("Worker chua duoc gan (binding) voi CSDL D1. Hay kiem tra lai buoc Binding trong huong dan.", 500);

    try {
      // ---- Kiem tra ket noi (cong khai, dung cho nut "Test ket noi") ----
      if (path === "/api/health" && method === "GET") {
        await env.DB.prepare("SELECT 1").first();
        return json({ ok: true, db: true, message: "Ket noi CSDL D1 thanh cong" });
      }

      // ---- Dang nhap ----
      if (path === "/api/login" && method === "POST") {
        const b = await readBody(request);
        const username = toText(b.username);
        const password = String(b.password || "");
        if (!username || !password) return err("Vui long nhap ten dang nhap va mat khau", 422);
        // Tim tai khoan theo username truoc; khong co thi thu theo so Eload
        // (diem ban dang nhap bang so Eload, nhu huong dan tren o dang nhap).
        let user = await env.DB.prepare("SELECT * FROM nguoi_dung WHERE username = ?")
          .bind(username)
          .first();
        if (!user) {
          user = await env.DB.prepare("SELECT * FROM nguoi_dung WHERE so_eload = ? AND so_eload IS NOT NULL AND TRIM(so_eload) != ''")
            .bind(username)
            .first();
        }
        if (!user || !user.active) return err("Tai khoan khong ton tai hoac da bi khoa", 401);
        const hash = await hashPassword(password, user.salt);
        if (hash !== user.password_hash) return err("Mat khau khong dung", 401);
        await withUnitName(env, user);
        // Ghi log dang nhap (phuc vu module Thong ke dang nhap)
        try {
          await ensureLoginLog(env);
          await env.DB.prepare("INSERT INTO dang_nhap_log (user_id, username, ho_ten, thoi_gian) VALUES (?, ?, ?, ?)")
            .bind(user.id, user.username, user.ho_ten, saigonNow())
            .run();
        } catch (e) { /* loi ghi log khong duoc chan dang nhap */ }
        // Tai khoan van dung mat khau mac dinh -> bat doi mat khau truoc khi
        // vao he thong (chi cap token doi mat khau 15 phut, khong vao duoc
        // cac chuc nang khac).
        if (password === DEFAULT_PASSWORD) {
          const token = await signToken(env, {
            sub: user.id,
            username: user.username,
            role: user.role,
            pwchange: 1,
            exp: Math.floor(Date.now() / 1000) + PWCHANGE_TTL_SECONDS,
          });
          return json({ ok: true, must_change_password: true, token, user: publicUser(user) });
        }
        const token = await signToken(env, {
          sub: user.id,
          username: user.username,
          role: user.role,
          exp: Math.floor(Date.now() / 1000) + TOKEN_TTL_SECONDS,
        });
        return json({ ok: true, token, user: publicUser(user) });
      }

      // ---- Doi mat khau (tu doi sau khi dang nhap, hoac bat buoc doi o lan
      // dau khi tai khoan van dung mat khau mac dinh). Chap nhan ca token
      // doi mat khau (pwchange) va token dang nhap thuong. Mat khau moi phai
      // >= 8 ky tu va khac mat khau mac dinh. ----
      if (path === "/api/change-password" && method === "POST") {
        const h = request.headers.get("Authorization") || "";
        const m = h.match(/^Bearer\s+(.+)$/i);
        if (!m) return err("Phien dang nhap khong hop le hoac da het han. Vui long dang nhap lai.", 401);
        const payload = await verifyToken(env, m[1]);
        if (!payload) return err("Phien dang nhap khong hop le hoac da het han. Vui long dang nhap lai.", 401);
        const user = await env.DB.prepare("SELECT * FROM nguoi_dung WHERE id = ?")
          .bind(payload.sub)
          .first();
        if (!user || !user.active) return err("Tai khoan khong ton tai hoac da bi khoa", 401);
        const b = await readBody(request);
        const np = String(b.new_password || "");
        if (np.length < 8) return err("Mat khau moi phai co it nhat 8 ky tu", 422);
        if (np === DEFAULT_PASSWORD) return err("Mat khau moi khong duoc trung voi mat khau mac dinh", 422);
        const salt = randomSalt();
        const hash = await hashPassword(np, salt);
        await env.DB.prepare("UPDATE nguoi_dung SET password_hash = ?, salt = ? WHERE id = ?")
          .bind(hash, salt, user.id)
          .run();
        const token = await signToken(env, {
          sub: user.id,
          username: user.username,
          role: user.role,
          exp: Math.floor(Date.now() / 1000) + TOKEN_TTL_SECONDS,
        });
        return json({ ok: true, token, user: publicUser(await withUnitName(env, user)) });
      }

      // ---- Danh muc goi cuoc: cong khai, KHONG can dang nhap ----
      // (cong cu Uoc tinh tren trang chu cong khai cung dung danh muc nay)
      if (path === "/api/packages" && method === "GET") {
        await ensurePackages(env);
        const res = await env.DB.prepare("SELECT * FROM goi_cuoc ORDER BY ten_goi, chu_ky").all();
        return json({ ok: true, packages: res.results || [] });
      }

      // ---- Anh truyen thong goi cuoc: phuc vu qua Worker, KHONG can dang nhap
      // (the <img> khong gui duoc token Authorization, nen endpoint nay phai
      //  dung truoc khoi yeu cau dang nhap phia duoi)
      const imgMatch = path.match(/^\/api\/packages\/image\/(.+)$/);
      if (imgMatch && method === "GET") {
        const key = decodeURIComponent(imgMatch[1]);
        if (!/^goi-cuoc\/[A-Za-z0-9._-]+$/.test(key)) return err("Anh khong hop le", 400);
        if (!env.ANH) return err("Chua cau hinh R2 Object Storage", 501);
        const obj = await env.ANH.get(key);
        if (!obj) return err("Khong tim thay anh", 404);
        const headers = new Headers();
        obj.writeHttpMetadata(headers);
        headers.set("Cache-Control", "public, max-age=86400");
        headers.set("Access-Control-Allow-Origin", "*");
        return new Response(obj.body, { headers });
      }

      // ---- Cac API con lai deu can dang nhap ----
      await ensureUserColumns(env); // dam bao cac cot bo sung da co truoc khi truy van
      const me = await requireAuth(request, env);
      if (!me) return err("Phien dang nhap khong hop le hoac da het han. Vui long dang nhap lai.", 401);
      const isAdmin = me.role === "admin";
      const isSubAdmin = me.role === "subadmin";
      // SubAdmin dung day du quyen nhu Admin (17/11), TRU: khoa/mo khoa bang,
      // xoa bang du lieu, thay the bang dang khoa, cap role admin/subadmin va
      // xem module Cau hinh ket noi D1 — cac cho do van giu isAdmin.
      const isAdminLike = isAdmin || isSubAdmin;
      const isLeader = me.role === "leader";
      // Chuyen vien (nhan su noi bo role staff + chuc danh "Chuyên viên"):
      // duoc xem so lieu tuong duong Lanh dao don vi — pham vi cay don vi
      // cua minh. Khong ap dung cho module Cham soc diem ban (van chi
      // admin/lanh dao duoc gan diem truc tiep).
      const isLeaderLike = isLeader || (me.role === "staff" && me.chuc_danh === "Chuyên viên");
      // Lanh dao don vi: xem du lieu cua cac user trong don vi cua minh VA
      // cac don vi truc thuoc (cay don_vi qua parent_id); neu chua gan don
      // vi thi tam xem du lieu cua chinh minh.
      const isUnitScoped = isLeaderLike && !!me.don_vi_id;
      const isPrivileged = isAdmin || isSubAdmin; // Admin & SubAdmin: xem du lieu toan tinh
      const canManageUsers = isAdmin || isSubAdmin; // Admin & SubAdmin: quan ly nguoi dung

      if (path === "/api/me" && method === "GET") {
        return json({ ok: true, user: publicUser(await withUnitName(env, me)) });
      }

      // ---- Quan ly don vi ----
      if (path === "/api/units" && method === "GET") {
        const res = await env.DB.prepare(
          "SELECT id, ma_don_vi, ten_don_vi, parent_id FROM don_vi ORDER BY ma_don_vi"
        ).all();
        return json({ ok: true, units: res.results || [] });
      }
      if (path === "/api/units" && method === "POST") {
        if (!isAdminLike && !hasModuleExplicit(me, "units")) return err("Chi admin/subadmin hoac tai khoan duoc cap module Quan ly don vi moi co quyen tao don vi", 403);
        const b = await readBody(request);
        if (!toText(b.ma_don_vi) || !toText(b.ten_don_vi)) return err("Thieu ma don vi hoac ten don vi", 422);
        const r = await env.DB.prepare(
          "INSERT INTO don_vi (ma_don_vi, ten_don_vi, parent_id) VALUES (?, ?, ?)"
        )
          .bind(toText(b.ma_don_vi), toText(b.ten_don_vi), b.parent_id ? Number(b.parent_id) : null)
          .run();
        return json({ ok: true, id: r.meta.last_row_id });
      }
      const unitMatch = path.match(/^\/api\/units\/(\d+)$/);
      if (unitMatch && method === "PUT") {
        if (!isAdminLike && !hasModuleExplicit(me, "units")) return err("Chi admin/subadmin hoac tai khoan duoc cap module Quan ly don vi moi co quyen sua don vi", 403);
        const b = await readBody(request);
        await env.DB.prepare("UPDATE don_vi SET ma_don_vi = ?, ten_don_vi = ?, parent_id = ? WHERE id = ?")
          .bind(toText(b.ma_don_vi), toText(b.ten_don_vi), b.parent_id ? Number(b.parent_id) : null, Number(unitMatch[1]))
          .run();
        return json({ ok: true });
      }
      if (unitMatch && method === "DELETE") {
        if (!isAdminLike && !hasModuleExplicit(me, "units")) return err("Chi admin/subadmin hoac tai khoan duoc cap module Quan ly don vi moi co quyen xoa don vi", 403);
        await env.DB.prepare("UPDATE don_vi SET parent_id = NULL WHERE parent_id = ?").bind(Number(unitMatch[1])).run();
        await env.DB.prepare("DELETE FROM don_vi WHERE id = ?").bind(Number(unitMatch[1])).run();
        return json({ ok: true });
      }

      // ---- Quan ly kenh ban (module "Quan ly kenh ban", key users) va
      // Quan ly nguoi dung noi bo (module "Quan ly nguoi dung", key staff).
      // kind=channel: chi tai khoan diem ban (role='user');
      // kind=staff: tai khoan noi bo (admin/subadmin/leader/staff).
      if (path === "/api/users" && method === "GET") {
        if (!canManageUsers && !hasModuleExplicit(me, "users") && !hasModuleExplicit(me, "staff")) return err("Chi admin/subadmin hoac tai khoan duoc cap module Quan ly kenh ban / Quan ly nguoi dung moi co quyen xem danh sach", 403);
        const kind = url.searchParams.get("kind");
        const needKey = kind === "staff" ? "staff" : kind === "channel" ? "users" : null;
        if (needKey ? !hasModule(me, needKey) : !(hasModule(me, "users") || hasModule(me, "staff")))
          return err("Tai khoan khong co quyen su dung module nay", 403);
        const where = kind === "channel" ? " WHERE u.role = 'user'" : kind === "staff" ? " WHERE u.role != 'user'" : "";
        const res = await env.DB.prepare(
          "SELECT u.id, u.ma_kenh, u.ho_ten, u.username, u.role, u.so_eload, u.so_vi, u.ten_nhan_vien, u.sdt_nhan_vien, u.ma_hrm, u.ma_nhan_vien, u.chuc_danh, u.don_vi_id, d.ten_don_vi AS don_vi_ten, u.leader_id, l.ho_ten AS leader_ten, u.loai_kenh, u.mien_cham_soc, u.can_import, u.can_duyet_khoso, u.modules, u.lat, u.lng, u.active FROM nguoi_dung u LEFT JOIN don_vi d ON d.id = u.don_vi_id LEFT JOIN nguoi_dung l ON l.id = u.leader_id" + where + " ORDER BY u.ho_ten"
        ).all();
        return json({ ok: true, users: (res.results || []).map(publicUser) });
      }
      // Danh sach chuc danh trong module Quan ly nguoi dung (nhan su noi bo)
      const CHUC_DANH_LIST = ["Lãnh đạo đơn vị", "Chuyên viên", "Nhân viên kinh doanh", "Quản trị viên"];
      // Chuc danh + co SubAdmin -> role he thong
      const staffRoleFrom = (chucDanh, isSubAdmin) => {
        if (isSubAdmin) return "subadmin";
        const cd = String(chucDanh || "").trim();
        if (cd === "Quản trị viên") return "admin";
        if (cd === "Lãnh đạo đơn vị") return "leader";
        return "staff"; // Chuyên viên / Nhân viên kinh doanh: chi xem so lieu cua chinh minh
      };
      // Module mac dinh khi tao tai khoan nhan su (admin khong tich tay)
      const defaultModulesForRole = (role) => {
        if (role === "admin") return null;
        if (role === "leader") return JSON.stringify(LEADER_MODULES);
        return JSON.stringify(DEFAULT_MODULES);
      };
      if (path === "/api/users" && method === "POST") {
        const b = await readBody(request);
        const kind = b.kind === "staff" ? "staff" : "channel";
        const needKey = kind === "staff" ? "staff" : "users";
        if (!canManageUsers && !hasModuleExplicit(me, needKey)) return err("Chi admin/subadmin hoac tai khoan duoc cap module nay moi co quyen tao nguoi dung", 403);
        if (!hasModule(me, needKey)) return err("Tai khoan khong co quyen su dung module nay", 403);
        if (!toText(b.ho_ten) || !toText(b.username)) return err("Thieu ho ten hoac user dang nhap", 422);
        const salt = randomSalt();
        const password = String(b.password || "Vnpt@2026");
        const hash = await hashPassword(password, salt);
        let newRole, newCanImport, newCanDuyetKhoso = 0, newModules, newMaNv = "", newChucDanh = "";
        if (kind === "channel") {
          // Kenh ban: luon la user, khong co quyen import; mac dinh 4 module
          // (Dashboard, Bao cao thong ke, Danh muc goi cuoc, Cai dat).
          newRole = "user";
          newCanImport = 0;
          if (isAdminLike && Array.isArray(b.modules)) newModules = JSON.stringify(b.modules.filter((k) => MODULE_KEYS.includes(k)));
          else newModules = JSON.stringify(DEFAULT_MODULES);
        } else {
          newMaNv = toText(b.ma_nhan_vien);
          newChucDanh = toText(b.chuc_danh);
          if (newChucDanh && !CHUC_DANH_LIST.includes(newChucDanh)) return err("Chuc danh khong hop le", 422);
          if (isAdmin) {
            newRole = staffRoleFrom(newChucDanh, b.subadmin);
          } else {
            // SubAdmin / user co quyen Quan ly nguoi dung tao nhan su: khong duoc cap subadmin/admin
            newRole = newChucDanh === "Lãnh đạo đơn vị" ? "leader" : "staff";
          }
          // Quyen import: chi admin/subadmin duoc cap khi tao (user co tick
          // module Quan ly nguoi dung thi khong — tranh tu cap quyen).
          newCanImport = isAdminLike && b.can_import ? 1 : 0;
          newCanDuyetKhoso = isAdminLike && b.can_duyet_khoso ? 1 : 0;
          if (isAdminLike && Array.isArray(b.modules)) newModules = JSON.stringify(b.modules.filter((k) => MODULE_KEYS.includes(k)));
          else newModules = defaultModulesForRole(newRole);
        }
        const latP = parseCoordField(b.lat, -90, 90);
        if (latP.error) return err("Vi do diem ban khong hop le (tu -90 den 90)", 422);
        const lngP = parseCoordField(b.lng, -180, 180);
        if (lngP.error) return err("Kinh do diem ban khong hop le (tu -180 den 180)", 422);
        // Lanh dao phu trach: chi nhan id cua tai khoan co role leader.
        let newLeaderId = null;
        if (b.leader_id) {
          const ld = await env.DB.prepare("SELECT id FROM nguoi_dung WHERE id = ? AND role = 'leader'").bind(Number(b.leader_id)).first();
          if (!ld) return err("Lanh dao phu trach khong ton tai hoac khong phai tai khoan Lanh dao don vi", 422);
          newLeaderId = ld.id;
        }
        // Loai kenh ban: DUQ/DBL/GARA/DDV (hoac de trong).
        const newLoaiKenh = normLoaiKenh(b.loai_kenh);
        if (toText(b.loai_kenh) && !newLoaiKenh) return err("Loai kenh ban khong hop le (DUQ/DBL/GARA/DDV)", 422);
        const r = await env.DB.prepare(
          "INSERT INTO nguoi_dung (ma_kenh, ho_ten, username, password_hash, salt, role, so_eload, so_vi, ten_nhan_vien, sdt_nhan_vien, ma_hrm, ma_nhan_vien, chuc_danh, don_vi_id, leader_id, loai_kenh, mien_cham_soc, can_import, can_duyet_khoso, modules, lat, lng) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )
          .bind(
            toText(b.ma_kenh), toText(b.ho_ten), toText(b.username), hash, salt,
            newRole,
            toText(b.so_eload), toText(b.so_vi), toText(b.ten_nhan_vien), toText(b.sdt_nhan_vien), toText(b.ma_hrm),
            newMaNv, newChucDanh,
            b.don_vi_id ? Number(b.don_vi_id) : null, newLeaderId, newLoaiKenh, kind === "channel" && b.mien_cham_soc ? 1 : 0, newCanImport, newCanDuyetKhoso, newModules, latP.val, lngP.val
          )
          .run();
        return json({ ok: true, id: r.meta.last_row_id });
      }
      // ---- Import nguoi dung tu Excel (kind=channel: diem ban; kind=staff: nhan su noi bo) ----
      if (path === "/api/users/import" && method === "POST") {
        if (!canManageUsers) return err("Chi admin/subadmin moi co quyen import", 403);
        const b = await readBody(request);
        const kind = b.kind === "staff" ? "staff" : "channel";
        const needKey = kind === "staff" ? "staff" : "users";
        if (!hasModule(me, needKey)) return err("Tai khoan khong co quyen su dung module nay", 403);
        const rows = Array.isArray(b.rows) ? b.rows : [];
        if (!rows.length) return err("Khong co dong du lieu nao de import", 422);
        // Che do import: create (mac dinh) | update | replace
        // - create: chi them user chua co; user da ton tai thi bo qua.
        // - update: user da co thi cap nhat cac truong co du lieu moi trong file
        //   (truong de trong thi giu nguyen); chua co thi tao moi.
        // - replace: user da co thi ghi de toan bo thong tin theo file
        //   (truong de trong thi xoa); chua co thi tao moi.
        // Import khong bao gio doi role / can_import / modules cua user da co
        // (doi cac quyen nay trong form Sua); mat khau de trong thi giu nguyen
        // mat khau cu (tao moi thi dung mac dinh Vnpt@2026).
        const impMode = b.mode === "update" ? "update" : b.mode === "replace" ? "replace" : "create";
        let created = 0, updated = 0, skipped = 0;
        const errors = [];
        const warnings = [];
        for (let i = 0; i < rows.length; i++) {
          const r = rows[i] || {};
          const username = toText(r.username);
          const hoTen = toText(r.ho_ten);
          if (!username || !hoTen) {
            skipped++;
            errors.push({ row: i + 2, reason: "Thieu User dang nhap hoac Ho va ten" });
            continue;
          }
          const existing = await env.DB.prepare("SELECT id FROM nguoi_dung WHERE username = ?").bind(username).first();
          // Don vi: nhan id truc tiep, hoac tra theo ma/ten don vi trong file Excel
          let donViId = null, donViOk = false;
          if (r.don_vi_id) { donViId = Number(r.don_vi_id) || null; donViOk = true; }
          else if (toText(r.don_vi)) {
            const dv = await env.DB.prepare("SELECT id FROM don_vi WHERE ma_don_vi = ? OR ten_don_vi = ?")
              .bind(toText(r.don_vi), toText(r.don_vi))
              .first();
            if (dv) { donViId = dv.id; donViOk = true; }
            else warnings.push({ row: i + 2, reason: "Khong tim thay don vi '" + toText(r.don_vi) + "' — da de trong" });
          }
          // Toa do / Lanh dao phu trach / Loai kenh ban: chi ap dung cho diem ban (kind=channel)
          let impLat = null, impLng = null, latOk = false, lngOk = false;
          let leaderId = null, leaderOk = false;
          let impLoaiKenh = "";
          if (kind === "channel") {
            if (toText(r.lat) !== "") {
              const p = parseCoordField(r.lat, -90, 90);
              if (p.error) warnings.push({ row: i + 2, reason: "Vi do khong hop le — da giu nguyen" });
              else { impLat = p.val; latOk = true; }
            }
            if (toText(r.lng) !== "") {
              const p = parseCoordField(r.lng, -180, 180);
              if (p.error) warnings.push({ row: i + 2, reason: "Kinh do khong hop le — da giu nguyen" });
              else { impLng = p.val; lngOk = true; }
            }
            if (toText(r.leader_username)) {
              const ld = await env.DB.prepare("SELECT id FROM nguoi_dung WHERE username = ? AND role = 'leader'").bind(toText(r.leader_username)).first();
              if (ld) { leaderId = ld.id; leaderOk = true; }
              else warnings.push({ row: i + 2, reason: "Khong tim thay tai khoan lanh dao '" + toText(r.leader_username) + "' — da de trong" });
            }
            impLoaiKenh = normLoaiKenh(r.loai_kenh);
            if (toText(r.loai_kenh) && !impLoaiKenh) warnings.push({ row: i + 2, reason: "Loai kenh ban '" + toText(r.loai_kenh) + "' khong nhan ra — da de trong" });
          }
          // Truong nhan su: chi ap dung cho kind=staff
          let impMaNv = "", impChucDanh = "Nhân viên kinh doanh", impSubAdmin = false, impCanImport = 0, impModules = null;
          if (kind === "staff") {
            impMaNv = toText(r.ma_nhan_vien);
            const cdRaw = toText(r.chuc_danh);
            if (cdRaw && !CHUC_DANH_LIST.includes(cdRaw)) warnings.push({ row: i + 2, reason: "Chuc danh '" + cdRaw + "' khong hop le — da dung 'Nhân viên kinh doanh'" });
            else if (cdRaw) impChucDanh = cdRaw;
            impSubAdmin = !!r.subadmin;
            impCanImport = isAdminLike && r.can_import ? 1 : 0;
            if (isAdminLike && toText(r.modules)) {
              const keys = String(r.modules).split(",").map((s) => s.trim().toLowerCase()).filter((k) => MODULE_KEYS.includes(k));
              if (keys.length) impModules = JSON.stringify(keys);
              else warnings.push({ row: i + 2, reason: "Cot Modules khong co ma hop le — da dung mac dinh theo chuc danh" });
            }
          }
          if (existing) {
            if (impMode === "create") {
              skipped++;
              errors.push({ row: i + 2, reason: "User dang nhap da ton tai: " + username });
              continue;
            }
            const sets = [], binds = [];
            const setText = (col, raw) => {
              const v = toText(raw);
              if (impMode === "update") { if (v) { sets.push(col + " = ?"); binds.push(v); } }
              else { sets.push(col + " = ?"); binds.push(v); }
            };
            if (kind === "staff") {
              // Nhan su: chi cap nhat thong tin hanh chinh; khong doi role/can_import/modules
              setText("ma_nhan_vien", r.ma_nhan_vien);
              setText("ho_ten", r.ho_ten);
              if (impMode === "replace") { sets.push("chuc_danh = ?"); binds.push(impChucDanh); }
              else if (toText(r.chuc_danh)) { sets.push("chuc_danh = ?"); binds.push(impChucDanh); }
              if (impMode === "replace") { sets.push("don_vi_id = ?"); binds.push(donViOk ? donViId : null); }
              else if (donViOk) { sets.push("don_vi_id = ?"); binds.push(donViId); }
            } else {
              setText("ma_kenh", r.ma_kenh);
              setText("ho_ten", r.ho_ten);
              setText("so_eload", r.so_eload);
              setText("so_vi", r.so_vi);
              setText("ten_nhan_vien", r.ten_nhan_vien);
              setText("sdt_nhan_vien", r.sdt_nhan_vien);
              setText("ma_hrm", r.ma_hrm);
              if (impMode === "replace") { sets.push("loai_kenh = ?"); binds.push(impLoaiKenh); }
              else if (impLoaiKenh) { sets.push("loai_kenh = ?"); binds.push(impLoaiKenh); }
              if (impMode === "replace") { sets.push("don_vi_id = ?"); binds.push(donViOk ? donViId : null); }
              else if (donViOk) { sets.push("don_vi_id = ?"); binds.push(donViId); }
              if (impMode === "replace") { sets.push("leader_id = ?"); binds.push(leaderOk ? leaderId : null); }
              else if (leaderOk) { sets.push("leader_id = ?"); binds.push(leaderId); }
              if (impMode === "replace") { sets.push("lat = ?"); binds.push(latOk ? impLat : null); sets.push("lng = ?"); binds.push(lngOk ? impLng : null); }
              else { if (latOk) { sets.push("lat = ?"); binds.push(impLat); } if (lngOk) { sets.push("lng = ?"); binds.push(impLng); } }
            }
            const pw = String(r.password || "");
            let pwHash = null, pwSalt = null;
            if (pw) { pwSalt = randomSalt(); pwHash = await hashPassword(pw, pwSalt); }
            if (sets.length || pwHash) {
              let sql = "UPDATE nguoi_dung SET " + sets.join(", ");
              if (pwHash) sql += (sets.length ? ", " : "") + "password_hash = ?, salt = ?";
              sql += " WHERE id = ?";
              const allBinds = binds.concat(pwHash ? [pwHash, pwSalt] : []).concat([existing.id]);
              await env.DB.prepare(sql).bind(...allBinds).run();
            }
            updated++;
            continue;
          }
          const salt = randomSalt();
          const hash = await hashPassword(String(r.password || "Vnpt@2026"), salt);
          if (kind === "staff") {
            // Nhan su moi: role suy tu chuc danh + SubAdmin (subadmin import thi khong duoc cap subadmin/admin)
            const newRole = isAdmin ? staffRoleFrom(impChucDanh, impSubAdmin) : (impChucDanh === "Lãnh đạo đơn vị" ? "leader" : "staff");
            const newModules = impModules || defaultModulesForRole(newRole);
            await env.DB.prepare(
              "INSERT INTO nguoi_dung (ho_ten, username, password_hash, salt, role, ma_nhan_vien, chuc_danh, don_vi_id, can_import, modules) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            )
              .bind(hoTen, username, hash, salt, newRole, impMaNv, impChucDanh, donViOk ? donViId : null, impCanImport, newModules)
              .run();
          } else {
            // Diem ban moi: luon la user, khong co quyen import, mac dinh 4 module
            await env.DB.prepare(
              "INSERT INTO nguoi_dung (ma_kenh, ho_ten, username, password_hash, salt, role, so_eload, so_vi, ten_nhan_vien, sdt_nhan_vien, ma_hrm, don_vi_id, leader_id, loai_kenh, can_import, modules, lat, lng) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            )
              .bind(
                toText(r.ma_kenh), hoTen, username, hash, salt,
                "user",
                toText(r.so_eload), toText(r.so_vi), toText(r.ten_nhan_vien), toText(r.sdt_nhan_vien), toText(r.ma_hrm), donViOk ? donViId : null, leaderOk ? leaderId : null, impLoaiKenh, 0,
                JSON.stringify(DEFAULT_MODULES),
                latOk ? impLat : null, lngOk ? impLng : null
              )
              .run();
          }
          created++;
        }
        return json({ ok: true, created, updated, skipped, errors: errors.slice(0, 50), warnings: warnings.slice(0, 50) });
      }
      const userMatch = path.match(/^\/api\/users\/(\d+)$/);
      if (userMatch && method === "PUT") {
        const b = await readBody(request);
        const kind = b.kind === "staff" ? "staff" : "channel";
        const needKey = kind === "staff" ? "staff" : "users";
        if (!canManageUsers && !hasModuleExplicit(me, needKey)) return err("Chi admin/subadmin hoac tai khoan duoc cap module nay moi co quyen sua nguoi dung", 403);
        if (!hasModule(me, needKey)) return err("Tai khoan khong co quyen su dung module nay", 403);
        const uid = Number(userMatch[1]);
        const cur = await env.DB.prepare("SELECT role, can_import, can_duyet_khoso, modules, chuc_danh FROM nguoi_dung WHERE id = ?").bind(uid).first();
        if (!cur) return err("Khong tim thay nguoi dung", 404);
        // Khong cho sua tai khoan khac module (kenh ban <-> nhan su)
        if (kind === "channel" && cur.role !== "user") return err("Tai khoan nay thuoc module Quan ly nguoi dung", 422);
        if (kind === "staff" && cur.role === "user") return err("Tai khoan nay thuoc module Quan ly kenh ban", 422);
        if (!toText(b.ho_ten)) return err("Thieu ho ten", 422);
        let newRole = cur.role, newCanImport = cur.can_import, newCanDuyetKhoso = cur.can_duyet_khoso, newModules = cur.modules;
        let newMaNv = null, newChucDanh = null; // null = khong doi cot nay
        if (kind === "staff") {
          newMaNv = toText(b.ma_nhan_vien);
          newChucDanh = ("chuc_danh" in b) ? toText(b.chuc_danh) : (cur.chuc_danh || "");
          if (newChucDanh && !CHUC_DANH_LIST.includes(newChucDanh)) return err("Chuc danh khong hop le", 422);
          const subAdm = ("subadmin" in b) ? !!b.subadmin : cur.role === "subadmin";
          // Doi role: CHI admin (cap/nang/hạ admin/subadmin la quyen rieng cua admin).
          if (isAdmin) {
            newRole = staffRoleFrom(newChucDanh, subAdm);
          } else {
            // SubAdmin / user co quyen Quan ly nguoi dung: khong duoc nang/hạ
            // loai tai khoan admin/subadmin; chi doi duoc leader <-> staff.
            if (cur.role === "admin" || cur.role === "subadmin") newRole = cur.role;
            else newRole = newChucDanh === "Lãnh đạo đơn vị" ? "leader" : "staff";
          }
          // Quyen import + modules: admin/subadmin duoc dat; user chi co tick
          // module Quan ly nguoi dung thi KHONG (tranh tu cap quyen cho minh).
          if (isAdminLike) {
            newCanImport = b.can_import ? 1 : 0;
            newCanDuyetKhoso = b.can_duyet_khoso ? 1 : 0;
            if (Array.isArray(b.modules)) newModules = JSON.stringify(b.modules.filter((k) => MODULE_KEYS.includes(k)));
          }
          if (uid === me.id && newRole !== me.role) return err("Khong the tu doi loai tai khoan cua chinh minh", 422);
        } else {
          newRole = "user";
          if (isAdminLike && Array.isArray(b.modules)) newModules = JSON.stringify(b.modules.filter((k) => MODULE_KEYS.includes(k)));
        }
        const latP = parseCoordField(b.lat, -90, 90);
        if (latP.error) return err("Vi do diem ban khong hop le (tu -90 den 90)", 422);
        const lngP = parseCoordField(b.lng, -180, 180);
        if (lngP.error) return err("Kinh do diem ban khong hop le (tu -180 den 180)", 422);
        let newLeaderId = null;
        if (b.leader_id) {
          const ld = await env.DB.prepare("SELECT id FROM nguoi_dung WHERE id = ? AND role = 'leader'").bind(Number(b.leader_id)).first();
          if (!ld) return err("Lanh dao phu trach khong ton tai hoac khong phai tai khoan Lanh dao don vi", 422);
          newLeaderId = ld.id;
        }
        const newLoaiKenh = normLoaiKenh(b.loai_kenh);
        if (toText(b.loai_kenh) && !newLoaiKenh) return err("Loai kenh ban khong hop le (DUQ/DBL/GARA/DDV)", 422);
        const sets = ["ho_ten = ?", "don_vi_id = ?", "active = ?", "role = ?", "can_import = ?", "can_duyet_khoso = ?", "modules = ?"];
        const binds = [toText(b.ho_ten), b.don_vi_id ? Number(b.don_vi_id) : null, b.active === false ? 0 : 1, newRole, newCanImport, newCanDuyetKhoso, newModules];
        if (kind === "staff") {
          sets.push("ma_nhan_vien = ?", "chuc_danh = ?"); binds.push(newMaNv, newChucDanh);
        } else {
          sets.push("ma_kenh = ?", "so_eload = ?", "so_vi = ?", "ten_nhan_vien = ?", "sdt_nhan_vien = ?", "ma_hrm = ?",
            "leader_id = ?", "loai_kenh = ?", "mien_cham_soc = ?", "lat = ?", "lng = ?");
          binds.push(toText(b.ma_kenh), toText(b.so_eload), toText(b.so_vi), toText(b.ten_nhan_vien),
            toText(b.sdt_nhan_vien), toText(b.ma_hrm), newLeaderId, newLoaiKenh, b.mien_cham_soc ? 1 : 0, latP.val, lngP.val);
        }
        await env.DB.prepare("UPDATE nguoi_dung SET " + sets.join(", ") + " WHERE id = ?").bind(...binds, uid).run();
        if (b.password) {
          const salt = randomSalt();
          const hash = await hashPassword(String(b.password), salt);
          await env.DB.prepare("UPDATE nguoi_dung SET password_hash = ?, salt = ? WHERE id = ?")
            .bind(hash, salt, uid)
            .run();
        }
        return json({ ok: true });
      }
      if (userMatch && method === "DELETE") {
        if (!canManageUsers && !hasModuleExplicit(me, "users") && !hasModuleExplicit(me, "staff")) return err("Chi admin/subadmin hoac tai khoan duoc cap module Quan ly kenh ban / Quan ly nguoi dung moi co quyen xoa nguoi dung", 403);
        if (!(hasModule(me, "users") || hasModule(me, "staff"))) return err("Tai khoan khong co quyen su dung module nay", 403);
        if (Number(userMatch[1]) === me.id) return err("Khong the tu xoa tai khoan dang dang nhap", 422);
        const leadRef = await env.DB.prepare("SELECT COUNT(*) AS c FROM nguoi_dung WHERE leader_id = ?").bind(Number(userMatch[1])).first();
        if (leadRef && leadRef.c > 0) return err("Khong the xoa — nguoi dung nay dang la Lanh dao phu trach cua " + leadRef.c + " diem ban. Hay gan lai lanh dao phu trach truoc khi xoa.", 422);
        await env.DB.prepare("DELETE FROM nguoi_dung WHERE id = ?").bind(Number(userMatch[1])).run();
        return json({ ok: true });
      }
      // ---- Xoa nhieu nguoi dung cung luc (theo danh sach da danh dau) ----
      if (path === "/api/users/bulk-delete" && method === "POST") {
        if (!canManageUsers && !hasModuleExplicit(me, "users") && !hasModuleExplicit(me, "staff")) return err("Chi admin/subadmin hoac tai khoan duoc cap module Quan ly kenh ban / Quan ly nguoi dung moi co quyen xoa nguoi dung", 403);
        if (!(hasModule(me, "users") || hasModule(me, "staff"))) return err("Tai khoan khong co quyen su dung module nay", 403);
        const b = await readBody(request);
        const ids = [...new Set((Array.isArray(b.ids) ? b.ids : []).map(Number).filter((n) => n > 0))];
        if (!ids.length) return err("Chua chon nguoi dung nao de xoa", 422);
        let deleted = 0;
        const skipped = [];
        for (const id of ids) {
          if (id === me.id) { skipped.push({ id, reason: "Khong the tu xoa tai khoan dang dang nhap" }); continue; }
          const leadRef = await env.DB.prepare("SELECT COUNT(*) AS c FROM nguoi_dung WHERE leader_id = ?").bind(id).first();
          if (leadRef && leadRef.c > 0) { skipped.push({ id, reason: "Dang la Lanh dao phu trach cua " + leadRef.c + " diem ban — hay gan lai lanh dao phu trach truoc khi xoa" }); continue; }
          const r = await env.DB.prepare("DELETE FROM nguoi_dung WHERE id = ?").bind(id).run();
          if ((r.meta.changes || 0) > 0) deleted++;
          else skipped.push({ id, reason: "Khong tim thay nguoi dung" });
        }
        return json({ ok: true, deleted, skipped });
      }
      // ---- Gan/go quyen module hang loat cho nhan su (muc Quan ly nguoi dung, 15/11) ----
      // Admin chon nhieu user + 1 module, bam Gan hoac Go: 1 lan goi cap nhat het.
      if (path === "/api/users/bulk-modules" && method === "POST") {
        if (!isAdminLike) return err("Chi admin/subadmin moi co quyen gan/go module hang loat", 403);
        if (!hasModule(me, "staff")) return err("Tai khoan khong co quyen su dung module Quan ly nguoi dung", 403);
        const b = await readBody(request);
        const module = String(b.module || "").trim();
        if (!MODULE_KEYS.includes(module)) return err("Module khong hop le", 422);
        const kind = b.kind === "pos" ? "pos" : b.kind === "staff" ? "staff" : "";
        const action = b.action === "remove" ? "remove" : "assign";
        const ids = [...new Set((Array.isArray(b.ids) ? b.ids : []).map(Number).filter((n) => n > 0))];
        if (!ids.length) return err("Chua chon nguoi dung nao", 422);
        let updated = 0, unchanged = 0;
        const skipped = [];
        for (const id of ids) {
          const row = await env.DB.prepare("SELECT id, role, modules FROM nguoi_dung WHERE id = ?").bind(id).first();
          if (!row) { skipped.push({ id, reason: "Khong tim thay nguoi dung" }); continue; }
          if (kind === "staff" && row.role === "user") { skipped.push({ id, reason: "Tai khoan diem ban duoc quan ly trong module Quan ly kenh ban" }); continue; }
          if (kind === "pos" && row.role !== "user") { skipped.push({ id, reason: "Chi ap dung cho tai khoan diem ban" }); continue; }
          const mods = parseModules(row.modules);
          if (mods === null) {
            // Tai khoan chua thiet lap rieng: mac dinh dung du quyen theo vai tro.
            if (action === "assign") { unchanged++; continue; } // da co quyen roi
            // Go khoi tai khoan day du quyen: cu the hoa thanh toan bo module tru key nay.
            const next = MODULE_KEYS.filter((k) => k !== module);
            await env.DB.prepare("UPDATE nguoi_dung SET modules = ? WHERE id = ?").bind(JSON.stringify(next), id).run();
            updated++;
            continue;
          }
          const has = mods.includes(module);
          if (action === "assign" && has) { unchanged++; continue; }
          if (action === "remove" && !has) { unchanged++; continue; }
          const next = action === "assign" ? [...mods, module] : mods.filter((k) => k !== module);
          await env.DB.prepare("UPDATE nguoi_dung SET modules = ? WHERE id = ?").bind(JSON.stringify(next), id).run();
          updated++;
        }
        return json({ ok: true, updated, unchanged, skipped });
      }
      // ---- Reset mat khau nhan su ve mac dinh Vnpt@2026 (module Quan ly nguoi dung) ----
      const resetMatch = path.match(/^\/api\/users\/(\d+)\/reset-password$/);
      if (resetMatch && method === "POST") {
        if (!canManageUsers) return err("Chi admin/subadmin moi co quyen reset mat khau", 403);
        if (!hasModule(me, "staff")) return err("Tai khoan khong co quyen su dung module Quan ly nguoi dung", 403);
        const rid = Number(resetMatch[1]);
        if (rid === me.id) return err("Khong the reset mat khau chinh minh tai day — doi mat khau trong module Cai dat", 422);
        const target = await env.DB.prepare("SELECT id, role FROM nguoi_dung WHERE id = ?").bind(rid).first();
        if (!target) return err("Khong tim thay nguoi dung", 404);
        if (target.role === "user") return err("Tai khoan diem ban duoc quan ly trong module Quan ly kenh ban", 422);
        const salt = randomSalt();
        const hash = await hashPassword("Vnpt@2026", salt);
        await env.DB.prepare("UPDATE nguoi_dung SET password_hash = ?, salt = ? WHERE id = ?").bind(hash, salt, rid).run();
        return json({ ok: true });
      }

      // ---- Quan ly loai du lieu dau vao ----
      if (path === "/api/datatypes" && method === "GET") {
        const types = await getDataTypes(env);
        return json({ ok: true, types });
      }
      if (path === "/api/datatypes" && method === "POST") {
        if (!isAdminLike) return err("Chi admin/subadmin moi co quyen tao loai du lieu", 403);
        const b = await readBody(request);
        const code = String(b.code || "").trim().toUpperCase();
        const name = toText(b.name);
        const fmt = b.fmt === "MMYY" ? "MMYY" : "MMYYYY";
        const columns = Array.isArray(b.columns) ? b.columns : [];
        if (!/^[A-Z][A-Z0-9_]{1,11}$/.test(code)) return err("Ma loai du lieu khong hop le (2-12 ky tu, bat dau bang chu cai, chi gom chu/so/_)", 422);
        if (!name) return err("Thieu ten loai du lieu", 422);
        if (!columns.length) return err("Loai du lieu phai co it nhat 1 cot", 422);
        const keys = new Set();
        for (const c of columns) {
          if (!/^[a-z][a-z0-9_]*$/.test(String(c.key || ""))) return err("Khoa cot khong hop le: " + (c.key || ""), 422);
          if (keys.has(c.key)) return err("Trung khoa cot: " + c.key, 422);
          keys.add(c.key);
        }
        // money_col / time_col KHONG bat buoc nua (loai du lieu ban hang co the
        // de "Khong dung") — cac loai thieu 2 cot nay tu dong khong lot vao
        // Dashboard/Bao cao chi tra hoa hong (aggregateSummary da loc san).
        for (const rc of ["eload_col"]) {
          if (!b[rc] || !keys.has(b[rc])) return err("Chua chon cot vai tro bat buoc: " + rc, 422);
        }
        const salesKind = ["doanh_thu", "san_luong"].includes(b.sales_kind) ? b.sales_kind : "";
        for (const rc of ["money_col", "time_col", "time_fallback_col", "vi_col", "sub_col", "pkg_col", "trans_col", "status_col", "reason_col", "key_col", "kenh_col", "sales_unit_col", "sales_eload_col", "sales_kenh_col", "sales_price_col", "sales_qty_col", "sales_result_col", "sales_subtype_col"]) {
          if (b[rc] && !keys.has(b[rc])) return err("Cot vai tro khong nam trong danh sach cot: " + rc, 422);
        }
        const exists = (await getDataTypes(env)).some((t) => t.code === code || t.prefix === code);
        if (exists) return err("Ma loai du lieu da ton tai: " + code, 422);
        const cleanCols = columns.map((c) => ({
          key: String(c.key), label: toText(c.label) || String(c.key),
          type: ["money", "number", "date"].includes(c.type) ? c.type : "text",
        }));
        const r = await env.DB.prepare(
          "INSERT INTO loai_du_lieu (code, name, prefix, fmt, columns_json, money_col, time_col, time_fallback_col, eload_col, vi_col, sub_col, pkg_col, trans_col, status_col, reason_col, key_col, kenh_col, sales_unit_col, sales_eload_col, sales_kenh_col, sales_price_col, sales_qty_col, sales_result_col, sales_subtype_col, sales_kind, builtin) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)"
        )
          .bind(code, name, code, fmt, JSON.stringify(cleanCols),
            b.money_col, b.time_col, b.time_fallback_col || "", b.eload_col, b.vi_col || "",
            b.sub_col || "", b.pkg_col || "", b.trans_col || "", b.status_col || "", b.reason_col || "", b.key_col || "", b.kenh_col || "",
            b.sales_unit_col || "", b.sales_eload_col || "", b.sales_kenh_col || "", b.sales_price_col || "", b.sales_qty_col || "",
            b.sales_result_col || "", b.sales_subtype_col || "", salesKind)
          .run();
        return json({ ok: true, id: r.meta.last_row_id, code });
      }
      // Sua loai du lieu TU TAO (admin): doi duoc ten, danh sach cot va cac
      // cot vai tro. Khong doi duoc ma (dinh danh), dinh dang ten bang
      // (fmt) va khong sua duoc loai mac dinh — doi fmt sau khi da co bang
      // thang se lam mo coi cac bang cu.
      const dtPutMatch = path.match(/^\/api\/datatypes\/(\d+)$/);
      if (dtPutMatch && method === "PUT") {
        if (!isAdminLike) return err("Chi admin/subadmin moi co quyen sua loai du lieu", 403);
        const b = await readBody(request);
        const row = await env.DB.prepare("SELECT * FROM loai_du_lieu WHERE id = ?").bind(Number(dtPutMatch[1])).first();
        if (!row) return err("Loai du lieu khong ton tai", 404);
        if (row.builtin) return err("Khong sua duoc loai du lieu mac dinh", 403);
        const name = toText(b.name);
        const columns = Array.isArray(b.columns) ? b.columns : [];
        if (!name) return err("Thieu ten loai du lieu", 422);
        if (!columns.length) return err("Loai du lieu phai co it nhat 1 cot", 422);
        const keys = new Set();
        for (const c of columns) {
          if (!/^[a-z][a-z0-9_]*$/.test(String(c.key || ""))) return err("Khoa cot khong hop le: " + (c.key || ""), 422);
          if (keys.has(c.key)) return err("Trung khoa cot: " + c.key, 422);
          keys.add(c.key);
        }
        for (const rc of ["eload_col"]) {
          if (!b[rc] || !keys.has(b[rc])) return err("Chua chon cot vai tro bat buoc: " + rc, 422);
        }
        const salesKind = ["doanh_thu", "san_luong"].includes(b.sales_kind) ? b.sales_kind : "";
        for (const rc of ["money_col", "time_col", "time_fallback_col", "vi_col", "sub_col", "pkg_col", "trans_col", "status_col", "reason_col", "key_col", "kenh_col", "sales_unit_col", "sales_eload_col", "sales_kenh_col", "sales_price_col", "sales_qty_col", "sales_result_col", "sales_subtype_col"]) {
          if (b[rc] && !keys.has(b[rc])) return err("Cot vai tro khong nam trong danh sach cot: " + rc, 422);
        }
        const cleanCols = columns.map((c) => ({
          key: String(c.key), label: toText(c.label) || String(c.key),
          type: ["money", "number", "date"].includes(c.type) ? c.type : "text",
        }));
        await env.DB.prepare(
          "UPDATE loai_du_lieu SET name = ?, columns_json = ?, money_col = ?, time_col = ?, time_fallback_col = ?, eload_col = ?, vi_col = ?, sub_col = ?, pkg_col = ?, trans_col = ?, status_col = ?, reason_col = ?, key_col = ?, kenh_col = ?, sales_unit_col = ?, sales_eload_col = ?, sales_kenh_col = ?, sales_price_col = ?, sales_qty_col = ?, sales_result_col = ?, sales_subtype_col = ?, sales_kind = ? WHERE id = ?"
        )
          .bind(name, JSON.stringify(cleanCols),
            b.money_col, b.time_col, b.time_fallback_col || "", b.eload_col, b.vi_col || "",
            b.sub_col || "", b.pkg_col || "", b.trans_col || "", b.status_col || "", b.reason_col || "", b.key_col || "", b.kenh_col || "",
            b.sales_unit_col || "", b.sales_eload_col || "", b.sales_kenh_col || "", b.sales_price_col || "", b.sales_qty_col || "",
            b.sales_result_col || "", b.sales_subtype_col || "", salesKind, row.id)
          .run();
        return json({ ok: true, code: row.code });
      }
      const dtMatch = path.match(/^\/api\/datatypes\/(\d+)$/);
      if (dtMatch && method === "DELETE") {
        if (!isAdminLike) return err("Chi admin/subadmin moi co quyen xoa loai du lieu", 403);
        const t = await env.DB.prepare("SELECT * FROM loai_du_lieu WHERE id = ?").bind(Number(dtMatch[1])).first();
        if (!t) return err("Khong tim thay loai du lieu", 404);
        if (t.builtin) return err("Khong the xoa loai du lieu mac dinh cua he thong", 422);
        await env.DB.prepare("DELETE FROM loai_du_lieu WHERE id = ?").bind(Number(dtMatch[1])).run();
        return json({ ok: true });
      }

      // ---- Import du lieu dau vao tu Excel ----
      if (path === "/api/import/tables" && method === "GET") {
        if (!hasModule(me, "import")) return err("Tai khoan khong co quyen su dung module Quan ly du lieu dau vao", 403);
        const types = await getDataTypes(env);
        const out = [];
        for (const t of types) {
          const tables = await listMonthlyTables(env, t.prefix);
          for (const name of tables) {
            const c = await env.DB.prepare('SELECT COUNT(*) AS n FROM "' + name + '"').first();
            out.push({ table: name, code: t.code, rows: c ? c.n : 0, locked: await isTableLocked(env, name), last_import_at: await lastImportAt(env, name) });
          }
        }
        // Bang danh sach kenh ban / CBCNV theo thang
        for (const [pfx, code] of [[KENH_BAN_PREFIX, "KENH_BAN"], [CBCNV_PREFIX, "CBCNV"]]) {
          const tables = await listMonthlyTables(env, pfx);
          for (const name of tables) {
            const c = await env.DB.prepare('SELECT COUNT(*) AS n FROM "' + name + '"').first();
            out.push({ table: name, code, rows: c ? c.n : 0, locked: await isTableLocked(env, name), last_import_at: await lastImportAt(env, name) });
          }
        }
        // Bang tram BTS (5.13) + luu luong tram BTS (5.14). Luu y:
        // listMonthlyTables("BTS") khop ca BTS_LL* (LIKE "BTS_%") nen
        // loc rieng bang regex cho tung loai.
        for (const [pfx, code, re] of [["BTS", "BTS", /^BTS_\d{6}$/], ["BTS_LL3G", "BTS_LL3G", /^BTS_LL3G_\d{6}$/], ["BTS_LL4G", "BTS_LL4G", /^BTS_LL4G_\d{6}$/], ["BTS_LL5G", "BTS_LL5G", /^BTS_LL5G_\d{6}$/]]) {
          const tables = (await listMonthlyTables(env, pfx)).filter((n) => re.test(n));
          for (const name of tables) {
            const c = await env.DB.prepare('SELECT COUNT(*) AS n FROM "' + name + '"').first();
            out.push({ table: name, code, rows: c ? c.n : 0, locked: await isTableLocked(env, name), last_import_at: await lastImportAt(env, name) });
          }
        }
        return json({ ok: true, tables: out });
      }
      // ---- Xoa bang du lieu da import ----
      const tblMatch = path.match(/^\/api\/import\/tables\/([A-Za-z0-9_]+)$/);
      if (tblMatch && method === "DELETE") {
        if (!hasModule(me, "import")) return err("Tai khoan khong co quyen su dung module Quan ly du lieu dau vao", 403);
        if (!isAdmin && (isSubAdmin || !me.can_import)) return err("Tai khoan khong co quyen xoa bang du lieu (SubAdmin khong duoc phep xoa bang)", 403);
        const name = tblMatch[1];
        const types = await getDataTypes(env);
        const okName = types.some((t) => new RegExp("^" + t.prefix + "_\\d{4,6}$").test(name)) ||
          /^(kenh_ban|cbcnv)_\d{6}$/.test(name) || /^BTS(_LL[345]G)?_\d{6}$/.test(name);
        if (!okName) return err("Ten bang khong hop le", 422);
        await env.DB.prepare('DROP TABLE IF EXISTS "' + name + '"').run();
        return json({ ok: true, table: name });
      }
      // ---- Trang thai khoa thay the cua 1 bang thang ----
      if (path === "/api/import/table-lock" && method === "GET") {
        if (!hasModule(me, "import")) return err("Tai khoan khong co quyen su dung module Quan ly du lieu dau vao", 403);
        const name = url.searchParams.get("table") || "";
        if (!name) return err("Thieu ten bang", 422);
        const locked = await isTableLocked(env, name);
        return json({ ok: true, table: name, locked, can_replace: isAdmin || !locked });
      }
      // ---- Admin khoa / mo khoa thay the cho 1 bang thang ----
      if (path === "/api/table-locks" && method === "POST") {
        if (!isAdmin) return err("Chi admin moi co quyen khoa/mo khoa bang du lieu", 403);
        const b = await readBody(request);
        const name = toText(b.table);
        if (!name) return err("Thieu ten bang", 422);
        await ensureTableLocks(env);
        await env.DB.prepare(
          "INSERT INTO khoa_bang (ten_bang, khoa, updated_by, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(ten_bang) DO UPDATE SET khoa = excluded.khoa, updated_by = excluded.updated_by, updated_at = excluded.updated_at"
        )
          .bind(name, b.locked ? 1 : 0, me.username, saigonNow())
          .run();
        return json({ ok: true, table: name, locked: !!b.locked });
      }
      if (path === "/api/import" && method === "POST") {
        if (!isAdminLike && !me.can_import && !hasModuleExplicit(me, "import")) return err("Tai khoan khong co quyen import du lieu", 403);
        if (!hasModule(me, "import")) return err("Tai khoan khong co quyen su dung module Quan ly du lieu dau vao", 403);
        const b = await readBody(request);
        const types = await getDataTypes(env);
        const dtype = types.find((t) => t.code === String(b.loai || "").toUpperCase());
        if (!dtype) return err("Loai du lieu khong ton tai: " + (b.loai || ""), 422);
        const mode = b.mode === "replace" ? "replace" : b.mode === "create" ? "create" : "append"; // append = Cap nhat, replace = Thay the, create = Tao moi
        const thang = Number(b.thang);
        const nam = Number(b.nam);
        const columns = typeColumnsSQL(dtype);
        const colNames = columns.map(([n]) => n);
        // Chi giu cac truong khop voi bang map du lieu; dong rong bi loai bo.
        const rawRows = Array.isArray(b.rows) ? b.rows : [];
        const rows = rawRows.filter((row) => {
          if (!row || typeof row !== "object") return false;
          return colNames.some((n) => {
            const v = row[n];
            return v !== null && v !== undefined && String(v).trim() !== "";
          });
        });
        if (!thang || thang < 1 || thang > 12 || !nam) return err("Thang/nam import khong hop le", 422);
        if (!rows.length) return err("Khong co dong du lieu nao de import", 422);
        const table = tableNameForType(dtype, thang, nam);
        // Phan quyen thay the theo tung bang: admin luon duoc phep; user co quyen
        // import chi duoc thay the khi bang KHONG bi khoa (mac dinh: thang hien
        // tai mo, cac thang truoc do khoa tru khi admin mo khoa).
        if (mode === "replace" && !isAdmin) {
          const locked = await isTableLocked(env, table);
          if (locked) return err("Bang du lieu " + table + " dang bi khoa thay the. Chi admin moi duoc thay the du lieu cua bang nay. Lien he admin de mo khoa neu can.", 403);
        }
        if (mode === "create") {
          // Che do Tao moi: chi import khi bang thang nay chua ton tai,
          // tranh import trung lam nhan doi so lieu.
          const ex = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name = ?").bind(table).first();
          if (ex) return err("Bang du lieu " + table + " da ton tai. Hay dung che do 'Cap nhat' de nap them du lieu, hoac 'Thay the' de xoa du lieu cu va nap lai tu dau.", 409);
        }
        if (mode === "replace") {
          await env.DB.prepare('DROP TABLE IF EXISTS "' + table + '"').run();
        }
        await env.DB.prepare(createTableSQL(table, columns)).run();
        await ensureListColumns(env, table, columns);
        const numericCols = new Set(columns.filter(([, t]) => t === "REAL").map(([n]) => n));
        const sql =
          'INSERT INTO "' + table + '" (' + colNames.map((n) => '"' + n + '"').join(", ") +
          ", imported_by) VALUES (" + colNames.map(() => "?").join(", ") + ", ?)";
        let inserted = 0;
        const CHUNK = 100;
        for (let i = 0; i < rows.length; i += CHUNK) {
          const batch = rows.slice(i, i + CHUNK).map((row) => {
            const vals = colNames.map((n) => {
              const v = row[n];
              return numericCols.has(n) ? toNumber(v) : toText(v);
            });
            vals.push(me.username);
            return env.DB.prepare(sql).bind(...vals);
          });
          await env.DB.batch(batch);
          inserted += batch.length;
        }
        return json({ ok: true, table, inserted, mode });
      }

            // ---- Import du lieu TTCSKH (module 5.9 "Import du lieu TTCSKH") ----
      // 9 loai du lieu dau vao cho Dashboard TTCSKH, lay truong dung theo file
      // Excel anh gui: 5 loai KQTH OB (13/11, file chi co hang tieu de) + 4 loai
      // Tong hop Autocall (14/11, file co 1 dong du lieu mau QNH). IPCC sua lai
      // theo file moi 14/11: chi con 20 cot (bo 8 cot "So TB duoc goi N lan" bi
      // trung ten). Moi thang 1 bang PREFIX_MMYYYY; 3 che do nhu import chung:
      // Tao moi (409 neu bang da co), Cap nhat (nap them dong vao bang da co),
      // Thay the (xoa bang roi nap lai). Map cot THEO VI TRI (khong theo ten)
      // vi file CKN co 2 cot "Chu ky goi" (cot 10: truoc OB; cot 20: goi moi).
      // NGOAI LE: IPCC map THEO TEN (14/11, theo yeu cau anh) vi file du lieu
      // IPCC da bi xoa bot cot — trung ten thi map, khong trung thi bo qua.
      // So dung toNumberTtcskh (khong dung toNumber chung) vi file TH co o text
      // dang "62.35%" — dau . la thap phan, khong phai hang nghin.
      // Parse so cho import TTCSKH: o so Excel truyen thang; o text co the la
      // "62.35%" (dau . la thap phan, kieu file TH Autocall) hoac "150.000"
      // (dau . la hang nghin, dinh dang VN). toNumber() chung luon hieu dau .
      // la hang nghin nen se bien "62.35%" thanh 6235 — sai 100 lan.
      const toNumberTtcskh = (v) => {
        if (v === null || v === undefined || v === "") return 0;
        if (typeof v === "number") return Number.isNaN(v) ? 0 : v;
        let str = String(v).trim().replace(/%/g, "").replace(/\s+/g, "");
        if (!str) return 0;
        if (str.includes(",")) return toNumber(str); // "1.234,56" / "62,35": VN
        if (/^-?\d{1,3}(\.\d{3})+$/.test(str)) return toNumber(str); // "150.000"
        const n = parseFloat(str.replace(/[^0-9.\-]/g, ""));
        return Number.isNaN(n) ? 0 : n;
      };
      const TTCSKH_TYPES = [
        { code: "OBCKN", name: "KQTH OB gia hạn CKN", prefix: "OBCKN", columns: [
          ["so_thue_bao", "TEXT", "Số thuê bao"], ["ngay_kich_hoat", "TEXT", "Ngày kích hoạt"], ["ten_chuong_trinh", "TEXT", "Tên chương trình"], ["tinh", "TEXT", "Tỉnh"], ["ma_tinh_cu", "TEXT", "Mã tỉnh cũ"], ["user_dtv", "TEXT", "User ĐTV"], ["ma_hrm", "TEXT", "Mã HRM"], ["phong_ban", "TEXT", "Phòng ban"], ["ma_goi_truoc_ob", "TEXT", "Mã gói trước khi OB"], ["chu_ky_goi", "TEXT", "Chu kỳ gói (trước OB)"], ["doanh_thu_goi_truoc_gh", "REAL", "Doanh thu gói trước khi gia hạn"], ["trang_thai_ob", "TEXT", "Trạng thái OB"], ["ll_duoc_dong_y_dk", "TEXT", "Liên lạc được-KH đồng ý Đk"], ["ll_duoc_chua_co_nhu_cau", "TEXT", "Liên lạc được-KH chưa có nhu cầu sd gói"], ["ll_duoc_goi_cuoc_chua_phu_hop", "TEXT", "Liên lạc được-gói cước chưa phù hợp"], ["ll_duoc_dang_dung_sim_mang_khac", "TEXT", "Liên lạc được-KH đang dùng SIM có gói của mạng khác"], ["ll_duoc_hen_goi_lai", "TEXT", "Liên lạc được-KH hẹn gọi lại"], ["thoi_gian_thuc_hien_ob", "TEXT", "Thời gian thực hiện OB"], ["ma_goi_dv_moi", "TEXT", "Mã gói dịch vụ mới"], ["chu_ky_goi_moi", "TEXT", "Chu kỳ gói (gói mới)"], ["doanh_thu_dk_gh", "REAL", "Doanh thu ĐK/GH"], ["chu_ky_gia_han", "TEXT", "Chu kỳ gia hạn"], ["nghiep_vu_goi", "TEXT", "Nghiệp vụ gói"], ["ngay_mo_dv", "TEXT", "Ngày mở dịch vụ"], ["nguon_dk_gh", "TEXT", "Nguồn ĐK/GH"], ["gh_dk_tc_ccos_ob", "TEXT", "Gia hạn/đăng ký thành công qua CCOS - OB"], ["gia_han_tu_dong", "TEXT", "Gia hạn tự động"], ["tb_chuyen_doi_goi", "TEXT", "TB chuyển đổi gói"], ["tb_chuyen_doi_goi_tc", "TEXT", "TB chuyển đổi gói thành công"], ["loai_thue_bao", "TEXT", "Loại thuê bao"], ["tb_truyen_thong_5g", "TEXT", "TB được truyền thông 5G"],
        ] },
        { code: "OBCKD", name: "KQTH OB gia hạn CKD", prefix: "OBCKD", columns: [
          ["so_thue_bao", "TEXT", "Số thuê bao"], ["ten_chuong_trinh", "TEXT", "Tên chương trình"], ["tinh", "TEXT", "Tỉnh"], ["user_dtv", "TEXT", "User ĐTV"], ["ma_hrm", "TEXT", "Mã HRM"], ["phong_ban", "TEXT", "Phòng ban"], ["ma_goi_truoc_ob", "TEXT", "Mã gói trước khi OB"], ["chu_ky_goi_truoc_ob", "TEXT", "Chu kỳ gói trước OB"], ["doanh_thu_goi_truoc_gh", "REAL", "Doanh thu gói trước khi gia hạn"], ["trang_thai_ob", "TEXT", "Trạng thái OB"], ["ll_duoc_dong_y_dk", "TEXT", "Liên lạc được-KH đồng ý Đk"], ["ll_duoc_chua_co_nhu_cau", "TEXT", "Liên lạc được-KH chưa có nhu cầu sd gói"], ["ll_duoc_goi_cuoc_chua_phu_hop", "TEXT", "Liên lạc được-gói cước chưa phù hợp"], ["ll_duoc_dang_dung_sim_mang_khac", "TEXT", "Liên lạc được-KH đang dùng SIM có gói của mạng khác"], ["ll_duoc_hen_goi_lai", "TEXT", "Liên lạc được-KH hẹn gọi lại"], ["thoi_gian_thuc_hien_ob", "TEXT", "Thời gian thực hiện OB"], ["ma_goi_dv_moi", "TEXT", "Mã gói dịch vụ mới"], ["chu_ky_goi_sau_ob", "TEXT", "Chu kỳ gói sau OB"], ["doanh_thu_dk_gh", "REAL", "Doanh thu ĐK/GH"], ["chu_ky_gia_han", "TEXT", "Chu kỳ gia hạn"], ["nghiep_vu_goi", "TEXT", "Nghiệp vụ gói"], ["ngay_mo_dv", "TEXT", "Ngày mở dịch vụ"], ["nguon_dk_gh", "TEXT", "Nguồn ĐK/GH"], ["gh_dk_tc_ccos_ob", "TEXT", "Gia hạn/đăng ký thành công qua CCOS - OB"], ["gia_han_tu_dong", "TEXT", "Gia hạn tự động"], ["tb_chuyen_doi_goi", "TEXT", "TB chuyển đổi gói"], ["tb_chuyen_doi_goi_tc", "TEXT", "TB chuyển đổi gói thành công"], ["loai_thue_bao", "TEXT", "Loại thuê bao"], ["tb_truyen_thong_5g", "TEXT", "TB được truyền thông 5G"], ["tinh_cu", "TEXT", "Tỉnh cũ"],
        ] },
        { code: "OBBG", name: "KQTH OB bán gói", prefix: "OBBG", columns: [
          ["so_thue_bao", "TEXT", "Số thuê bao"], ["tinh", "TEXT", "Tỉnh"], ["ma_tinh_cu", "TEXT", "Mã tỉnh cũ"], ["user_dtv", "TEXT", "User ĐTV"], ["ma_hrm", "TEXT", "Mã HRM"], ["phong_ban", "TEXT", "Phòng ban"], ["ten_tap", "TEXT", "Tên tập"], ["muc_tieu_thoai_t1", "REAL", "Mục tiêu dùng thoại tháng T-1"], ["muc_tieu_data_t1", "REAL", "Mục tiêu dùng Data tháng T-1"], ["loai_thue_bao", "TEXT", "Loại thuê bao"], ["ut1", "TEXT", "UT1"], ["ut2", "TEXT", "UT2"], ["ut3", "TEXT", "UT3"], ["thoi_gian_thuc_hien_ob", "TEXT", "Thời gian thực hiện OB"], ["goi_cuoc_dang_ky", "TEXT", "Gói cước đăng ký"], ["chu_ky_goi", "TEXT", "Chu kỳ gói"], ["doanh_thu_dang_ky", "REAL", "Doanh thu đăng ký"], ["ngay_mo_dv", "TEXT", "Ngày mở dịch vụ"], ["nguon_dk_gh", "TEXT", "Nguồn ĐK/GH"], ["tb_truyen_thong_5g", "TEXT", "TB được truyền thông 5G"],
        ] },
        { code: "OBHVC", name: "KQTH OB Tập HVC", prefix: "OBHVC", columns: [
          ["so_thue_bao", "TEXT", "Số thuê bao"], ["ten_chuong_trinh", "TEXT", "Tên chương trình"], ["tinh", "TEXT", "Tỉnh"], ["user_dtv", "TEXT", "User ĐTV"], ["ma_hrm", "TEXT", "Mã HRM"], ["phong_ban", "TEXT", "Phòng ban"], ["ma_goi_truoc_ob", "TEXT", "Mã gói trước khi OB"], ["chu_ky_goi", "TEXT", "Chu kỳ gói"], ["doanh_thu_goi_truoc_gh", "REAL", "Doanh thu gói trước khi gia hạn"], ["thoi_gian_thuc_hien_ob", "TEXT", "Thời gian thực hiện OB"], ["ma_goi_gh_dk_moi", "TEXT", "Mã gói gia hạn/ đăng ký mới"], ["chu_ky_goi_moi", "TEXT", "Chu kỳ gói mới"], ["doanh_thu_dk_gh", "REAL", "Doanh thu ĐK/GH"], ["chu_ky_gia_han", "TEXT", "Chu kỳ gia hạn"], ["nguon_dk_gh", "TEXT", "Nguồn ĐK/GH"], ["ngay_mo_dv", "TEXT", "Ngày mở dịch vụ"], ["nghiep_vu_goi", "TEXT", "Nghiệp vụ gói"], ["gh_dk_tc_ccos_ob", "TEXT", "Gia hạn/đăng ký thành công qua CCOS - OB"], ["gia_han_tu_dong", "TEXT", "Gia hạn tự động"], ["nhom_nguoi_dung", "TEXT", "Nhóm người dùng"], ["kha_nang_chuyen_goi", "TEXT", "Khả năng chuyển gói"], ["thiet_bi", "TEXT", "Thiết bị"], ["tb_chuyen_doi_goi", "TEXT", "TB chuyển đổi gói"], ["tb_chuyen_doi_goi_tc", "TEXT", "TB chuyển đổi gói thành công"], ["loai_thue_bao", "TEXT", "Loại thuê bao"], ["tb_truyen_thong_5g", "TEXT", "TB được truyền thông 5G"], ["tinh_cu", "TEXT", "Tỉnh cũ"],
        ] },
        { code: "IPCC", name: "TH IPCC (BC177)", prefix: "IPCC", columns: [
          ["thoi_gian", "TEXT", "Thời gian"], ["ma_tinh", "TEXT", "Mã tỉnh"], ["chuong_trinh_ob", "TEXT", "Chương trình OB"], ["tong_tb_can_thuc_hien", "REAL", "Tổng số thuê bao cần thực hiện trong chương trình"], ["so_dtv", "REAL", "Số ĐTV"], ["tong_login_phut", "REAL", "Tổng login (Phút)"], ["tong_ready_phut", "REAL", "Tổng Ready (Phút)"], ["tong_tb_thuc_hien_ob", "REAL", "Tổng số thuê bao thực hiện OB"], ["tong_tb_goi_tc", "REAL", "Tổng thuê bao được gọi thành công"], ["ty_le_tb_ket_noi_tc", "REAL", "Tỷ lệ thuê bao kết nối thành công"], ["ty_le_tb_da_thuc_hien", "REAL", "Tỷ lệ thuê bao đã thực hiện trong chương trình"], ["tong_cuoc_goi_ra", "REAL", "Tổng cuộc gọi ra"], ["tong_cuoc_ket_noi_tc", "REAL", "Tổng cuộc kết nối thành công"], ["ty_le_cuoc_goi_ket_noi_tc", "REAL", "Tỷ lệ cuộc gọi kết nối thành công"], ["thoi_gian_giu_may_giay", "REAL", "Thời gian giữ máy (giây)"], ["thoi_gian_dam_thoai_giay", "REAL", "Thời gian đàm thoại (giây)"], ["thoi_luong_tb_giay_cuoc", "REAL", "Thời lượng trung bình (giây/cuộc)"], ["tb_cuoc_goi_tc_gio_login", "REAL", "TB cuộc gọi thành công/giờ login"], ["so_luong_cuoc_goi_tat_may", "REAL", "Số lượng cuộc gọi tắt máy"], ["ty_le_cuoc_goi_tat_may", "REAL", "Tỷ lệ cuộc gọi tắt máy/Số cuộc thực hiện OB"],
        ] },
        { code: "THCKN", name: "Tổng hợp Autocall CKN", prefix: "THCKN", columns: [
          ["tinh", "TEXT", "Tỉnh"], ["so_ktv", "REAL", "Số lượng khai thác viên"], ["tong_tg_dang_nhap_phut", "REAL", "Tổng thời gian đăng nhập (phút)"], ["tong_tg_mo_may_phut", "REAL", "Tổng thời gian mở máy (phút)"], ["tong_tg_dam_thoai_phut", "REAL", "Tổng thời gian đàm thoại (phút)"], ["sl_tb_dua_vao_ob", "REAL", "Số lượng thuê bao đưa vào OB của chương trình"], ["sl_tb_tt_dua_vao_ct", "REAL", "SL TB trả trước đưa vào CT"], ["sl_tb_ts_dua_vao_ct", "REAL", "SL TB trả sau đưa vào CT"], ["sl_tb_da_thuc_hien_ob", "REAL", "Số lượng thuê bao đã thực hiện OB"], ["ty_le_thuc_hien_ob", "REAL", "Tỷ lệ thực hiện OB"], ["sl_tb_ket_noi_tc", "REAL", "Số lượng thuê bao có kết nối thành công"], ["sl_tb_ket_noi_khong_tc", "REAL", "Số lượng thuê bao có kết nối Không thành công"], ["tong_so_cuoc_goi", "REAL", "Tổng số cuộc gọi"], ["tong_so_cuoc_goi_tc", "REAL", "Tổng số cuôc gọi thành công"], ["ty_le_tb_ket_noi_tc", "REAL", "Tỷ lệ TB có kết nối thành công"], ["tong_dt_goi_truoc_gh", "REAL", "Tổng doanh thu gói trước khi gia hạn"], ["dt_tt_truoc_gh", "REAL", "Doanh thu TT trước khi gia hạn"], ["dt_ts_truoc_gh", "REAL", "Doanh thu TS trước khi gia hạn"], ["sl_tb_gia_han_dk_goi", "REAL", "Số lượng thuê bao gia hạn (đăng ký gói)"], ["sl_tb_tt_gia_han", "REAL", "SL TB trả trước gia hạn"], ["sl_tb_ts_gia_han", "REAL", "SL TB trả sau gia hạn"], ["dt_gia_han", "REAL", "Doanh thu gia hạn"], ["dt_gia_han_tt", "REAL", "Doanh thu gia hạn TT"], ["dt_gia_han_ts", "REAL", "Doanh thu gia hạn TS"], ["ty_le_tb_gia_han_goi", "REAL", "Tỷ lệ thuê bao gia hạn gói"], ["sl_tb_nguon_cdp", "REAL", "SL TB từ nguồn CDP"], ["sl_tb_nguon_ccos", "REAL", "SL TB từ nguồn CCOS"], ["sl_tb_khong_quay_so_blacklist", "REAL", "SL TB không quay số do Blacklist"], ["sl_tb_dkgh_nguon_cdp", "REAL", "SL TB ĐK/GH từ nguồn CDP"], ["sl_tb_dkgh_nguon_ccos", "REAL", "SL TB ĐK/GH từ nguồn CCOS"], ["sl_tb_nang_goi", "REAL", "SL TB nâng gói"], ["sl_tb_ha_goi", "REAL", "SL TB hạ gói"], ["sl_tb_nang_chu_ky", "REAL", "SL TB nâng chu kỳ"], ["sl_tb_ha_chu_ky", "REAL", "SL TB hạ chu kỳ"], ["sl_tb_gia_han", "REAL", "SL TB gia hạn"], ["sl_tb_dich_chuyen_dua_vao_ob", "REAL", "SL TB dịch chuyển gói đưa vào OB"], ["sl_tb_dich_chuyen_tc", "REAL", "SL TB dịch chuyển gói thành công"], ["ty_le_tb_dich_chuyen_tc", "REAL", "Tỷ lệ TB dịch chuyển thành công"],
        ] },
        { code: "THCKD", name: "Tổng hợp Autocall CKD", prefix: "THCKD", columns: [
          ["tinh", "TEXT", "Tỉnh"], ["so_ktv", "REAL", "Số lượng khai thác viên"], ["tong_tg_dang_nhap_phut", "REAL", "Tổng thời gian đăng nhập (phút)"], ["tong_tg_mo_may_phut", "REAL", "Tổng thời gian mở máy (phút)"], ["tong_tg_dam_thoai_phut", "REAL", "Tổng thời gian đàm thoại (phút)"], ["sl_tb_dua_vao_ob", "REAL", "Số lượng thuê bao đưa vào OB của chương trình"], ["sl_tb_tt_dua_vao_ct", "REAL", "SL TB trả trước đưa vào CT"], ["sl_tb_ts_dua_vao_ct", "REAL", "SL TB trả sau đưa vào CT"], ["sl_tb_da_thuc_hien_ob", "REAL", "Số lượng thuê bao đã thực hiện OB"], ["ty_le_thuc_hien_ob", "REAL", "Tỷ lệ thực hiện OB"], ["sl_tb_ket_noi_tc", "REAL", "Số lượng thuê bao có kết nối thành công"], ["sl_tb_ket_noi_khong_tc", "REAL", "Số lượng thuê bao có kết nối Không thành công"], ["tong_so_cuoc_goi", "REAL", "Tổng số cuộc gọi"], ["tong_so_cuoc_goi_tc", "REAL", "Tổng số cuôc gọi thành công"], ["ty_le_tb_ket_noi_tc", "REAL", "Tỷ lệ TB có kết nối thành công"], ["tong_dt_goi_truoc_gh", "REAL", "Tổng doanh thu gói trước khi gia hạn"], ["dt_tt_truoc_gh", "REAL", "Doanh thu TT trước khi gia hạn"], ["dt_ts_truoc_gh", "REAL", "Doanh thu TS trước khi gia hạn"], ["sl_tb_gia_han_dk_goi", "REAL", "Số lượng thuê bao gia hạn (đăng ký gói)"], ["sl_tb_tt_gia_han", "REAL", "SL TB trả trước gia hạn"], ["sl_tb_ts_gia_han", "REAL", "SL TB trả sau gia hạn"], ["dt_gia_han", "REAL", "Doanh thu gia hạn"], ["dt_gia_han_tt", "REAL", "Doanh thu gia hạn TT"], ["dt_gia_han_ts", "REAL", "Doanh thu gia hạn TS"], ["ty_le_tb_gia_han_goi", "REAL", "Tỷ lệ thuê bao gia hạn gói"], ["sl_tb_nguon_cdp", "REAL", "SL TB từ nguồn CDP"], ["sl_tb_nguon_ccos", "REAL", "SL TB từ nguồn CCOS"], ["sl_tb_khong_quay_so_blacklist", "REAL", "SL TB không quay số do Blacklist"], ["sl_tb_dkgh_nguon_cdp", "REAL", "SL TB ĐK/GH từ nguồn CDP"], ["sl_tb_dkgh_nguon_ccos", "REAL", "SL TB ĐK/GH từ nguồn CCOS"], ["sl_tb_nang_goi", "REAL", "SL TB nâng gói"], ["sl_tb_ha_goi", "REAL", "SL TB hạ gói"], ["sl_tb_nang_chu_ky", "REAL", "SL TB nâng chu kỳ"], ["sl_tb_ha_chu_ky", "REAL", "SL TB hạ chu kỳ"], ["sl_tb_gia_han", "REAL", "SL TB gia hạn"], ["sl_tb_dich_chuyen_dua_vao_ob", "REAL", "SL TB dịch chuyển gói đưa vào OB"], ["sl_tb_dich_chuyen_tc", "REAL", "SL TB dịch chuyển gói thành công"], ["ty_le_tb_dich_chuyen_tc", "REAL", "Tỷ lệ TB dịch chuyển thành công"],
        ] },
        { code: "THBG", name: "Tổng hợp Autocall bán gói", prefix: "THBG", columns: [
          ["tinh", "TEXT", "Tỉnh"], ["so_ktv", "REAL", "Số lượng KTV"], ["tong_tg_dang_nhap_phut", "REAL", "Tổng thời gian đăng nhập (phút)"], ["tong_tg_mo_may_phut", "REAL", "Tổng thời gian mở máy (phút)"], ["tong_tg_dam_thoai_phut", "REAL", "Tổng thời gian đàm thoại (phút)"], ["sl_tb_dua_vao_ob", "REAL", "Số lượng thuê bao đưa vào OB của chương trình"], ["sl_tb_tt_dua_vao_ct", "REAL", "SL TB trả trước đưa vào CT"], ["sl_tb_ts_dua_vao_ct", "REAL", "SL TB trả sau đưa vào CT"], ["sl_tb_da_thuc_hien_ob", "REAL", "Số lượng thuê bao đã thực hiện OB"], ["ty_le_thuc_hien_ob", "REAL", "Tỷ lệ thực hiện OB"], ["sl_tb_ket_noi_tc", "REAL", "Số lượng thuê bao có kết nối thành công"], ["ty_le_tb_ket_noi_tc", "REAL", "Tỷ lệ thuê bao có kết nối thành công"], ["sl_tb_dang_ky_goi", "REAL", "Số lượng thuê bao đăng ký gói"], ["sl_tb_tt_dang_ky", "REAL", "SL TB trả trước đăng ký"], ["sl_tb_ts_dang_ky", "REAL", "SL TB trả sau đăng ký"], ["dt_dang_ky_goi", "REAL", "Doanh thu đăng ký gói"], ["dt_dang_ky_tt", "REAL", "Doanh thu đăng ký TT"], ["dt_dang_ky_ts", "REAL", "Doanh thu đăng ký TS"], ["ty_le_tb_dang_ky_goi", "REAL", "Tỷ lệ thuê bao đăng ký gói"], ["sl_tb_nguon_cdp", "REAL", "SL TB từ nguồn CDP"], ["sl_tb_nguon_ccos", "REAL", "SL TB từ nguồn CCOS"], ["sl_tb_khong_quay_so_blacklist", "REAL", "SL TB không quay số do Blacklist"], ["sl_tb_dkgh_nguon_cdp", "REAL", "SL TB ĐK/GH từ nguồn CDP"], ["sl_tb_dkgh_nguon_ccos", "REAL", "SL TB ĐK/GH từ nguồn CCOS"],
        ] },
        { code: "THHVC", name: "Tổng hợp Autocall Tập HVC", prefix: "THHVC", columns: [
          ["tinh", "TEXT", "Tỉnh"], ["so_ktv", "REAL", "Số lượng khai thác viên"], ["tong_tg_dang_nhap_phut", "REAL", "Tổng thời gian đăng nhập (phút)"], ["tong_tg_mo_may_phut", "REAL", "Tổng thời gian mở máy (phút)"], ["tong_tg_dam_thoai_phut", "REAL", "Tổng thời gian đàm thoại (phút)"], ["tong_tb_dua_vao_ob_hvc", "REAL", "Tổng TB đưa vào OB HVC (dữ liệu đầu vào)"], ["sl_tb_ckd_dua_vao_ob", "REAL", "Số lượng thuê bao CKD đưa vào OB"], ["sl_tb_tt_ckd_dua_vao_ob", "REAL", "Số lượng thuê bao TT CKD đưa vào OB"], ["sl_tb_ts_ckd_dua_vao_ob", "REAL", "Số lượng thuê bao TS CKD đưa vào OB"], ["sl_tb_ckn_dua_vao_ob", "REAL", "Số lượng thuê bao CKN đưa vào OB"], ["sl_tb_tt_ckn_dua_vao_ob", "REAL", "Số lượng thuê bao TT CKN đưa vào OB"], ["sl_tb_ts_ckn_dua_vao_ob", "REAL", "Số lượng thuê bao TS CKN đưa vào OB"], ["sl_tb_bg_dua_vao_ob", "REAL", "Số lượng thuê bao BG đưa vào OB"], ["sl_tb_tt_bg_dua_vao_ob", "REAL", "Số lượng thuê bao TT BG đưa vào OB"], ["sl_tb_ts_bg_dua_vao_ob", "REAL", "Số lượng thuê bao TS BG đưa vào OB"], ["tong_tb_da_goi", "REAL", "Tổng thuê bao đã gọi"], ["sl_tb_ckd_da_goi", "REAL", "SL TB CKD đã gọi"], ["sl_tb_ckn_da_goi", "REAL", "SL TB CKN đã gọi"], ["sl_tb_bg_da_goi", "REAL", "SL TB Bán gói đã gọi"], ["tong_sl_tb_ket_noi_tc", "REAL", "Tổng số lượng thuê bao có kết nối thành công"], ["ty_le_tb_ket_noi_tc", "REAL", "Tỷ lệ TB có kết nối thành công"], ["tong_so_cuoc_goi_tc", "REAL", "Tổng số cuộc gọi thành công"], ["tong_sl_tb_dk_gh", "REAL", "Tổng số lượng TB đăng ký/ gia hạn"], ["sl_tb_tt_gh_dk", "REAL", "SL TB TT gia hạn/ đăng ký"], ["sl_tb_ts_gh_dk", "REAL", "SL TB TS gia hạn/ đăng ký"], ["sl_tb_gia_han_ckd", "REAL", "SL TB gia hạn CKD"], ["sl_tb_tt_ckd_gia_han", "REAL", "SL TB TT CKD gia hạn gói"], ["sl_tb_ts_ckd_gia_han", "REAL", "SL TB TS CKD gia hạn gói"], ["sl_tb_gia_han_ckn", "REAL", "SL TB gia hạn CKN"], ["sl_tb_tt_ckn_gia_han", "REAL", "SL TB TT CKN gia hạn gói"], ["sl_tb_ts_ckn_gia_han", "REAL", "SL TB TS CKN gia hạn gói"], ["sl_tb_dang_ky_goi", "REAL", "SL TB đăng ký gói"], ["sl_tb_tt_dang_ky_goi", "REAL", "SL TB TT đăng ký gói"], ["sl_tb_ts_dang_ky_goi", "REAL", "SL TB TS đăng ký gói"], ["dt_goi_ckd_truoc_gh", "REAL", "Doanh thu gói CKD trước khi gia hạn"], ["dt_goi_ckd_tt_truoc_gh", "REAL", "Doanh thu gói CKD TT trước khi gia hạn"], ["dt_goi_ckd_ts_truoc_gh", "REAL", "Doanh thu gói CKD TS trước khi gia hạn"], ["dt_goi_ckn_truoc_gh", "REAL", "Doanh thu gói CKN trước khi gia hạn"], ["dt_goi_ckn_tt_truoc_gh", "REAL", "Doanh thu gói CKN TT trước khi gia hạn"], ["dt_goi_ckn_ts_truoc_gh", "REAL", "Doanh thu gói CKN TS trước khi gia hạn"], ["tong_dt_dk_gh_hvc", "REAL", "Tổng doanh thu ĐK, GH HVC"], ["dt_gia_han_ckd", "REAL", "Doanh thu Gia hạn CKD"], ["dt_gia_han_ckd_tt", "REAL", "Doanh thu gia hạn CKD TT"], ["dt_gia_han_ckd_ts", "REAL", "Doanh thu gia hạn CKD TS"], ["dt_gia_han_ckn", "REAL", "Doanh thu Gia hạn CKN"], ["dt_gia_han_ckn_tt", "REAL", "Doanh thu gia hạn CKN TT"], ["dt_gia_han_ckn_ts", "REAL", "Doanh thu gia hạn CKN TS"], ["dt_ban_goi", "REAL", "Doanh thu Bán gói"], ["dt_dang_ky_bg_tt", "REAL", "Doanh thu đăng ký BG TT"], ["dt_dang_ky_bg_ts", "REAL", "Doanh thu đăng ký BG TS"], ["ty_le_tb_dk_gh_tong_tap", "REAL", "Tỷ lệ TB đăng ký gia hạn của tổng tập"], ["ty_le_gia_han_ckd", "REAL", "Tỷ lệ Gia hạn CKD"], ["ty_le_gia_han_ckn", "REAL", "Tỷ lệ Gia hạn CKN"], ["ty_le_ban_goi", "REAL", "Tỷ lệ Bán gói"], ["ty_le_thuc_hien_ob", "REAL", "Tỷ lệ thực hiện OB"], ["sl_tb_nguon_cdp", "REAL", "SL TB từ nguồn CDP"], ["sl_tb_nguon_ccos", "REAL", "SL TB từ nguồn CCOS"], ["sl_tb_khong_quay_so_blacklist", "REAL", "SL TB không quay số do Blacklist"], ["sl_tb_dkgh_nguon_cdp", "REAL", "SL TB ĐK/GH từ nguồn CDP"], ["sl_tb_dkgh_nguon_ccos", "REAL", "SL TB ĐK/GH từ nguồn CCOS"], ["sl_tb_nang_goi", "REAL", "SL TB nâng gói"], ["sl_tb_ha_goi", "REAL", "SL TB hạ gói"], ["sl_tb_nang_chu_ky", "REAL", "SL TB nâng chu kỳ"], ["sl_tb_ha_chu_ky", "REAL", "SL TB hạ chu kỳ"], ["sl_tb_gia_han", "REAL", "SL TB gia hạn"], ["sl_tb_dich_chuyen_dua_vao_ob", "REAL", "SL TB dịch chuyển gói đưa vào OB"], ["sl_tb_dich_chuyen_tc", "REAL", "SL TB dịch chuyển gói thành công"], ["ty_le_dich_chuyen_tc", "REAL", "Tỷ lệ dịch chuyển thành công"],
        ] },
      ];
      if (path === "/api/ttcskh/types" && method === "GET") {
        if (!isAdminLike && !me.can_import && !hasModuleExplicit(me, "import")) return err("Tai khoan khong co quyen import du lieu", 403);
        if (!hasModule(me, "import")) return err("Tai khoan khong co quyen su dung module Quan ly du lieu dau vao", 403);
        return json({ ok: true, types: TTCSKH_TYPES.map((t) => ({ code: t.code, name: t.name, prefix: t.prefix, columns: t.columns.map(([key, type, label]) => ({ key, type, label })) })) });
      }
      if (path === "/api/ttcskh/tables" && method === "GET") {
        if (!isAdminLike && !me.can_import && !hasModuleExplicit(me, "import")) return err("Tai khoan khong co quyen import du lieu", 403);
        if (!hasModule(me, "import")) return err("Tai khoan khong co quyen su dung module Quan ly du lieu dau vao", 403);
        const out = [];
        for (const t of TTCSKH_TYPES) {
          for (const name of await listMonthlyTables(env, t.prefix)) {
            const c = await env.DB.prepare('SELECT COUNT(*) n FROM "' + name + '"').first();
            out.push({ table: name, code: t.code, name: t.name, rows: c ? c.n : 0, locked: await isTableLocked(env, name), last_import_at: await lastImportAt(env, name) });
          }
        }
        out.sort((a, b) => a.table.localeCompare(b.table));
        return json({ ok: true, tables: out });
      }
      if (path === "/api/ttcskh/tables" && method === "DELETE") {
        if (!isAdmin) return err("Chi admin moi duoc xoa bang du lieu TTCSKH", 403);
        const name = String(url.searchParams.get("name") || "").trim();
        const t = TTCSKH_TYPES.find((x) => name.startsWith(x.prefix + "_"));
        if (!t || !/^[A-Z0-9]+_\d{6}$/.test(name)) return err("Ten bang khong hop le", 422);
        await env.DB.prepare('DROP TABLE IF EXISTS "' + name + '"').run();
        return json({ ok: true, table: name });
      }
      if (path === "/api/ttcskh/import" && method === "POST") {
        if (!isAdminLike && !me.can_import && !hasModuleExplicit(me, "import")) return err("Tai khoan khong co quyen import du lieu", 403);
        if (!hasModule(me, "import")) return err("Tai khoan khong co quyen su dung module Quan ly du lieu dau vao", 403);
        const b = await readBody(request);
        const dtype = TTCSKH_TYPES.find((t) => t.code === String(b.loai || "").toUpperCase());
        if (!dtype) return err("Loai du lieu TTCSKH khong ton tai: " + (b.loai || ""), 422);
        const mode = b.mode === "replace" ? "replace" : b.mode === "create" ? "create" : "update";
        const thang = Number(b.thang);
        const nam = Number(b.nam);
        if (!thang || thang < 1 || thang > 12 || !nam || nam < 2000 || nam > 2100) return err("Thang/nam import khong hop le", 422);
        const columns = dtype.columns.map(([n, t]) => [n, t]);
        const colNames = columns.map(([n]) => n);
        // Map cot: mac dinh THEO VI TRI (dong gui dang MANG theo dung thu tu cot
        // trong file). Rieng IPCC map THEO TEN: file du lieu IPCC cua anh da xoa
        // bot cot nen vi tri khong con khop; ten cot nao trung thi map, ten nao
        // khong trung thi bo qua (khong import), cot DB khong co trong file thi
        // de trong. Client gui kem headers (hang tieu de file).
        const normTtcskhHdr = (x) => String(x == null ? "" : x).normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d").replace(/Đ/g, "D").toLowerCase().replace(/\([^)]*\)/g, "").replace(/[^a-z0-9]/g, "");
        let colIndex = colNames.map((_, idx) => idx); // vi tri mac dinh
        let skippedHeaders = [];
        let mappedCols = colNames.length;
        const fileHeaders = Array.isArray(b.headers) ? b.headers.map((h) => String(h == null ? "" : h)) : [];
        if (dtype.code === "IPCC" && fileHeaders.length) {
          const labelToIdx = new Map();
          dtype.columns.forEach(([, , label], idx) => { const nk = normTtcskhHdr(label); if (!labelToIdx.has(nk)) labelToIdx.set(nk, idx); });
          colIndex = colNames.map(() => -1);
          fileHeaders.forEach((h, i) => {
            const ci = labelToIdx.get(normTtcskhHdr(h));
            if (ci === undefined) { if (String(h).trim() !== "") skippedHeaders.push(h); return; }
            if (colIndex[ci] === -1) colIndex[ci] = i; // 1 ten trung 2 lan: lay cot dau
          });
          mappedCols = colIndex.filter((i) => i >= 0).length;
          if (!mappedCols) return err("Khong co cot nao trong file khop voi dinh nghia bang IPCC. Hay kiem tra lai hang tieu de cua file.", 422);
        }
        // Dong gui dang MANG theo dung thu tu cot trong file.
        const rawRows = Array.isArray(b.rows) ? b.rows : [];
        const rows = rawRows.filter((row) => Array.isArray(row) && row.some((v) => v !== null && v !== undefined && String(v).trim() !== ""));
        if (!rows.length) return err("Khong co dong du lieu nao de import", 422);
        const table = monthTableName(dtype.prefix, nam + "-" + String(thang).padStart(2, "0"));
        if (mode === "replace" && !isAdmin) {
          const locked = await isTableLocked(env, table);
          if (locked) return err("Bang du lieu " + table + " dang bi khoa thay the. Chi admin moi duoc thay the du lieu cua bang nay. Lien he admin de mo khoa neu can.", 403);
        }
        if (mode === "create") {
          const ex = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name = ?").bind(table).first();
          if (ex) return err("Bang du lieu " + table + " da ton tai. Hay dung che do 'Cap nhat' de nap them du lieu, hoac 'Thay the' de xoa du lieu cu va nap lai tu dau.", 409);
        }
        if (mode === "replace") {
          await env.DB.prepare('DROP TABLE IF EXISTS "' + table + '"').run();
        }
        await env.DB.prepare(createTableSQL(table, columns)).run();
        await ensureListColumns(env, table, columns);
        const numericCols = new Set(columns.filter(([, t]) => t === "REAL").map(([n]) => n));
        const sql =
          'INSERT INTO "' + table + '" (' + colNames.map((n) => '"' + n + '"').join(", ") +
          ", imported_by) VALUES (" + colNames.map(() => "?").join(", ") + ", ?)";
        let inserted = 0;
        const CHUNK = 100;
        for (let i = 0; i < rows.length; i += CHUNK) {
          const batch = rows.slice(i, i + CHUNK).map((row) => {
            const vals = colNames.map((n, idx) => {
              const v = colIndex[idx] >= 0 ? row[colIndex[idx]] : undefined;
              return numericCols.has(n) ? toNumberTtcskh(v) : toText(v);
            });
            vals.push(me.username);
            return env.DB.prepare(sql).bind(...vals);
          });
          await env.DB.batch(batch);
          inserted += batch.length;
        }
        return json({ ok: true, table, type: dtype.code, inserted, mode, mapped_cols: mappedCols, total_cols: colNames.length, skipped_headers: skippedHeaders.slice(0, 10) });
      }

      // ---- Ket qua cham soc kenh ban (module 5.11 "Import ket qua cham soc kenh ban") ----
      // Dinh dang file: bao cao chi tiet cham soc diem ban (15 cot, hang tieu de
      // nam sau khoi tieu de — file mau co tieu de o hang 6; frontend tu tim
      // hang chua "Ma diem ban" trong 12 hang dau). Moi thang 1 bang CSKBH_MMYYYY.
      // Map cot THEO TEN (15 cot khong trung ten) — khac 5.9 (map theo vi tri).
      const CSKBH_PREFIX = "CSKBH";
      const CSKBH_COLUMNS = [
        ["stt", "TEXT", "STT"],
        ["ttkd", "TEXT", "TTKD"],
        ["phong_bhkv", "TEXT", "Phòng BHKV"],
        ["ten_diem_ban", "TEXT", "Tên điểm bán"],
        ["ma_diem_ban", "TEXT", "Mã điểm bán"],
        ["loai_diem_ban", "TEXT", "Loại điểm bán"],
        ["id_chuoi", "TEXT", "ID chuỗi"],
        ["nhan_vien_quan_ly", "TEXT", "Nhân viên quản lý"],
        ["ma_hrm_nv", "TEXT", "Mã HRM của nhân viên quản lý"],
        ["sdt_diem_ban", "TEXT", "Số điện thoại điểm bán"],
        ["ngay_cham_soc", "TEXT", "Ngày chăm sóc"],
        ["diem_danh_gia", "TEXT", "Điểm đánh giá"],
        ["cach_thuc_danh_gia", "TEXT", "Cách thức đánh giá"],
        ["trang_thai_cham_soc", "TEXT", "Trạng thái chăm sóc"],
        ["anh_roi_di", "TEXT", "Ảnh rời đi"],
      ];
      // Quy tac ghi nhan ket qua cham soc NVQL (anh Tuan chot 26/11/2026):
      // - Moi dong trong bang CSKBH deu tinh la 1 lan cham soc (du lieu import
      //   100% hop le): KHONG loc theo "Trang thai cham soc", KHONG doi anh roi
      //   di, KHONG kiem tra toa do. (Bang LD VNPT KV thi nguoc lai: chi ghi
      //   nhan luot tham thuc dia trong app, khong lay tu file import.)
      // - Cung 1 ngay cham soc nhieu lan chi tinh 1 lan (dem theo ngay khac nhau).
      // - DUQ: >= 2 ngay khac nhau/thang moi dat; DBL: >= 1 ngay/thang.
      // - Mau so: chi lay tu bang kenh_ban cua thang (480 dong T11/2026) + diem
      //   chi co trong file CS; KHONG cong tai khoan diem ban vao mau so (ma
      //   kenh tai khoan dang KBH... khac ma kenh_ban QNH... nen cong trung).
      const normCareStatus = (v) => String(v == null ? "" : v).trim().toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d").replace(/\s+/g, " ");
      // Chuan hoa ngay cham soc ve YYYY-MM-DD: nhan "DD/MM/YYYY" (file Excel/
      // CSV), "YYYY-MM-DD", ISO datetime (SheetJS cellDates) va serial Excel.
      const normCareDate = (v) => {
        if (v == null || v === "") return "";
        if (typeof v === "number" && Number.isFinite(v)) {
          const d = new Date(Math.round((v - 25569) * 86400 * 1000));
          return isNaN(d.getTime()) ? "" : d.toISOString().slice(0, 10);
        }
        const s = String(v).trim();
        let m = s.match(/^(\d{4})-(\d{2})-(\d{2})/);
        if (m) return m[1] + "-" + m[2] + "-" + m[3];
        m = s.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})/);
        if (m) return m[3] + "-" + m[2].padStart(2, "0") + "-" + m[1].padStart(2, "0");
        const d = new Date(s);
        return isNaN(d.getTime()) ? "" : d.toISOString().slice(0, 10);
      };
      if (path === "/api/cskbh/types" && method === "GET") {
        if (!isAdminLike && !me.can_import && !hasModuleExplicit(me, "import")) return err("Tai khoan khong co quyen import du lieu", 403);
        if (!hasModule(me, "import")) return err("Tai khoan khong co quyen su dung module Quan ly du lieu dau vao", 403);
        return json({ ok: true, types: [{ code: CSKBH_PREFIX, name: "Kết quả chăm sóc kênh bán hàng", prefix: CSKBH_PREFIX, columns: CSKBH_COLUMNS.map(([key, type, label]) => ({ key, type, label })) }] });
      }
      if (path === "/api/cskbh/tables" && method === "GET") {
        if (!isAdminLike && !me.can_import && !hasModuleExplicit(me, "import")) return err("Tai khoan khong co quyen import du lieu", 403);
        if (!hasModule(me, "import")) return err("Tai khoan khong co quyen su dung module Quan ly du lieu dau vao", 403);
        const out = [];
        for (const name of await listMonthlyTables(env, CSKBH_PREFIX)) {
          const c = await env.DB.prepare('SELECT COUNT(*) n FROM "' + name + '"').first();
          out.push({ table: name, code: CSKBH_PREFIX, name: "Kết quả chăm sóc kênh bán hàng", rows: c ? c.n : 0, locked: await isTableLocked(env, name), last_import_at: await lastImportAt(env, name) });
        }
        out.sort((a, b) => a.table.localeCompare(b.table));
        return json({ ok: true, tables: out });
      }
      if (path === "/api/cskbh/tables" && method === "DELETE") {
        if (!isAdmin) return err("Chi admin moi duoc xoa bang du lieu cham soc kenh ban", 403);
        const name = String(url.searchParams.get("name") || "").trim();
        if (!/^CSKBH_\d{6}$/.test(name)) return err("Ten bang khong hop le", 422);
        await env.DB.prepare('DROP TABLE IF EXISTS "' + name + '"').run();
        return json({ ok: true, table: name });
      }
      if (path === "/api/cskbh/import" && method === "POST") {
        if (!isAdminLike && !me.can_import && !hasModuleExplicit(me, "import")) return err("Tai khoan khong co quyen import du lieu", 403);
        if (!hasModule(me, "import")) return err("Tai khoan khong co quyen su dung module Quan ly du lieu dau vao", 403);
        const b = await readBody(request);
        const mode = b.mode === "replace" ? "replace" : b.mode === "create" ? "create" : "update";
        const thang = Number(b.thang);
        const nam = Number(b.nam);
        if (!thang || thang < 1 || thang > 12 || !nam || nam < 2000 || nam > 2100) return err("Thang/nam import khong hop le", 422);
        const columns = CSKBH_COLUMNS.map(([n, t]) => [n, t]);
        const colNames = columns.map(([n]) => n);
        // Map cot THEO TEN: chuan hoa tieu de file (bo dau, bo khoang trang, bo
        // phan trong ngoac) roi khop voi nhan cot he thong. Cot khong khop thi
        // bo qua; cot DB khong co trong file thi de trong. 0 cot khop -> loi.
        const normHdr = (x) => String(x == null ? "" : x).normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d").replace(/Đ/g, "D").toLowerCase().replace(/\([^)]*\)/g, "").replace(/[^a-z0-9]/g, "");
        const labelToIdx = new Map();
        CSKBH_COLUMNS.forEach(([, , label], idx) => { const nk = normHdr(label); if (!labelToIdx.has(nk)) labelToIdx.set(nk, idx); });
        const colIndex = colNames.map(() => -1);
        const fileHeaders = Array.isArray(b.headers) ? b.headers.map((h) => String(h == null ? "" : h)) : [];
        const skippedHeaders = [];
        fileHeaders.forEach((h, i) => {
          const ci = labelToIdx.get(normHdr(h));
          if (ci === undefined) { if (String(h).trim() !== "") skippedHeaders.push(h); return; }
          if (colIndex[ci] === -1) colIndex[ci] = i;
        });
        const mappedCols = colIndex.filter((i) => i >= 0).length;
        if (!mappedCols) return err("Khong co cot nao trong file khop voi dinh nghia bang cham soc kenh ban. Hay kiem tra lai hang tieu de cua file.", 422);
        if (colIndex[colNames.indexOf("ma_diem_ban")] < 0 || colIndex[colNames.indexOf("ngay_cham_soc")] < 0) return err("File thieu cot bat buoc 'Ma diem ban' hoac 'Ngay cham soc'. Hay kiem tra lai hang tieu de cua file.", 422);
        const rawRows = Array.isArray(b.rows) ? b.rows : [];
        const rows = [];
        let skippedEmptyMa = 0;
        for (const row of rawRows) {
          if (!Array.isArray(row) || !row.some((v) => v !== null && v !== undefined && String(v).trim() !== "")) continue;
          const maIdx = colIndex[colNames.indexOf("ma_diem_ban")];
          if (!String(row[maIdx] ?? "").trim()) { skippedEmptyMa++; continue; }
          rows.push(row);
        }
        if (!rows.length) return err("Khong co dong du lieu nao de import (cac dong deu thieu Ma diem ban).", 422);
        const table = monthTableName(CSKBH_PREFIX, nam + "-" + String(thang).padStart(2, "0"));
        if (mode === "replace" && !isAdmin) {
          const locked = await isTableLocked(env, table);
          if (locked) return err("Bang du lieu " + table + " dang bi khoa thay the. Chi admin moi duoc thay the du lieu cua bang nay. Lien he admin de mo khoa neu can.", 403);
        }
        if (mode === "create") {
          const ex = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name = ?").bind(table).first();
          if (ex) return err("Bang du lieu " + table + " da ton tai. Hay dung che do 'Cap nhat' de nap them du lieu, hoac 'Thay the' de xoa du lieu cu va nap lai tu dau.", 409);
        }
        if (mode === "replace") {
          await env.DB.prepare('DROP TABLE IF EXISTS "' + table + '"').run();
        }
        await env.DB.prepare(createTableSQL(table, columns)).run();
        await ensureListColumns(env, table, columns);
        const sql =
          'INSERT INTO "' + table + '" (' + colNames.map((n) => '"' + n + '"').join(", ") +
          ", imported_by) VALUES (" + colNames.map(() => "?").join(", ") + ", ?)";
        let inserted = 0;
        const CHUNK = 100;
        for (let i = 0; i < rows.length; i += CHUNK) {
          const batch = rows.slice(i, i + CHUNK).map((row) => {
            const vals = colNames.map((n, idx) => {
              const v = colIndex[idx] >= 0 ? row[colIndex[idx]] : undefined;
              return toText(v);
            });
            vals.push(me.username);
            return env.DB.prepare(sql).bind(...vals);
          });
          await env.DB.batch(batch);
          inserted += batch.length;
        }
        return json({ ok: true, table, type: CSKBH_PREFIX, inserted, skipped_empty_ma: skippedEmptyMa, mode, mapped_cols: mappedCols, total_cols: colNames.length, skipped_headers: skippedHeaders.slice(0, 10) });
      }

      // ---- Tong hop cham soc kenh ban cua NVQL kenh ----
      // Dung cho: bang diem tin NVQL tren Dashboard KBH + muc "Tong hop CS KBH
      // ---- So lieu di dong PTM (module 5.12 "Import so lieu di dong PTM") ----
      // 3 bieu BRIS, moi thang 1 bang BRIS_Pxx_MMYYYY. Map cot THEO TEN
      // (chuan hoa bo dau, GIU phan trong ngoac — P04 co 2 cot "Loai thue bao
      // (thang)" / "(Nam)" phan biet nho ngoac; P03 co "Ma don vi (DTCP)").
      // Dong thieu So TB/Thue bao bi bo qua (VD: dong chu ky cuoi file).
      // P01 co 2 cot trung nghia "Chu ky goi" (cot 25) va "CHU_KY_GOI" (cot 62):
      // lay cot dau, cot sau roi vao skipped_headers (file mau: 2 cot cung gia tri).
      // Day la NGUON DUY NHAT cho Dashboard di dong PTM (anh Tuan chot 29/11/2026);
      // quy tac tong hop SL/DT tu 3 bang nay se mo ta sau — hien dashboard van doc
      // SMCS + TNTTTB tam thoi.
      const BRIS_TYPES = [
        { code: "BRIS_P01", name: "Số liệu biểu di động trả trước PTM (BRIS P01)", prefix: "BRIS_P01", phone: "so_tb", columns: [["stt", "TEXT", "STT"], ["ma_don_vi", "TEXT", "Mã đơn vị"], ["don_vi", "TEXT", "Đơn vị"], ["phong_bh", "TEXT", "Phòng BH"], ["to_ban_hang", "TEXT", "Tổ bán hàng"], ["so_tb", "TEXT", "Số TB"], ["hinh_thuc_hoa_mang", "TEXT", "Hình thức hòa mạng"], ["loai_sim", "TEXT", "Loại SIM"], ["acc_name", "TEXT", "ACC NAME"], ["ngay_kich_hoat", "TEXT", "Ngày kích hoạt"], ["user_eload_dk_tttb", "TEXT", "User/ Eload ĐK TTTB"], ["cong_cu_dktttb", "TEXT", "Công cụ ĐKTTTB"], ["loai_kenh_nguoi_phat_trien_tb_dtcp", "TEXT", "Loại kênh người phát triển TB (DTCP)"], ["thanh_vien_kenh_cua_nguoi_phat_trien_tb_dtcp", "TEXT", "Thành viên kênh của người phát triển TB (DTCP)"], ["loai_kenh_cua_user_dang_ky_thong_tin_tb", "TEXT", "Loại kênh của User đăng ký thông tin TB"], ["thanh_vien_kenh_cua_user_dang_ky_tttb", "TEXT", "Thành viên kênh của user đăng ký TTTB"], ["ma_hrm_user_quan_ly_user_dang_ky_tttb", "TEXT", "Mã hrm user quản lý/user đăng ký TTTB"], ["ho_ten_user_quan_ly_user_dang_ky_tttb", "TEXT", "Họ tên user quản lý/user đăng ký TTTB"], ["diem_cham_tiep_thi_tb", "TEXT", "Điểm chạm tiếp thị TB"], ["ngay_tao_don_hang", "TEXT", "Ngày tạo đơn hàng"], ["ngay_hoan_thanh_don_hang", "TEXT", "Ngày hoàn thành đơn hàng"], ["doanh_thu_hoa_mang", "TEXT", "Doanh thu hòa mạng"], ["doanh_thu_goi", "TEXT", "Doanh thu gói"], ["ten_goi_cuoc", "TEXT", "Tên gói cước"], ["chu_ky_goi", "TEXT", "Chu kỳ gói"], ["user_dang_ky_goi_ma_hrm_quan_ly_user_dang_ky_goi", "TEXT", "User đăng ký gói/Mã HRM quản lý user đăng ký gói"], ["tinh_user_dang_ky_goi", "TEXT", "Tỉnh user đăng ký gói"], ["thu_lao_ban_goi_tam_tinh", "TEXT", "Thù lao bán gói (tạm tính)"], ["dt_tkc", "TEXT", "DT TKC"], ["ma_cua_user_tiep_thi_tb", "TEXT", "Mã của user tiếp thị TB"], ["so_dt_user_tiep_thi", "TEXT", "Số ĐT user tiếp thị"], ["loai_kenh_cua_user_tiep_thi", "TEXT", "Loại kênh của User tiếp thị"], ["thanh_vien_kenh_cua_user_tiep_thi", "TEXT", "Thành viên kênh của user tiếp thị"], ["ho_ten_nhan_vien_quan_ly_user_tiep_thi_tb", "TEXT", "Họ tên nhân viên quản lý user tiếp thị TB"], ["ma_hrm_cua_nhan_vien_quan_ly_user_tiep_thi_tb", "TEXT", "Mã HRM của nhân viên quản lý user tiếp thị TB"], ["to_bh_tiep_thi_tb", "TEXT", "Tổ BH tiếp thị TB"], ["phong_bh_tiep_thi_tb", "TEXT", "Phòng BH tiếp thị TB"], ["ttkd_tiep_thi_tb", "TEXT", "TTKD tiếp thị TB"], ["tinh_psc_theo_5917", "TEXT", "Tỉnh PSC (Theo 5917)"], ["tinh_xuat_ban", "TEXT", "Tỉnh xuất bán"], ["hinh_thuc_giao_hang", "TEXT", "Hình thức giao hàng"], ["loai_don_hang", "TEXT", "Loại đơn hàng"], ["loai_the_sim", "TEXT", "Loại thẻ sim"], ["hinh_thuc_thanh_toan", "TEXT", "Hình thức thanh toán"], ["ma_dhsx", "TEXT", "Mã DHSX"], ["ma_hrm_nhan_vien_tao_don_hang", "TEXT", "Mã HRM nhân viên tạo đơn hàng"], ["thanh_vien_kenh_nhan_vien_tao_don_hang", "TEXT", "Thành viên kênh nhân viên tạo đơn hàng"], ["pbh_quan_ly_nguoi_tao_don_hang", "TEXT", "PBH quản lý người tạo đơn hàng"], ["tinh_quan_ly_nhan_vien_tao_don_hang", "TEXT", "Tỉnh quản lý nhân viên tạo đơn hàng"], ["doi_tuong_khach_hang", "TEXT", "Đối tượng khách hàng"], ["ma_hrm_nguoi_giao_hang", "TEXT", "Mã HRM người giao hàng"], ["ten_nguoi_giao_hang", "TEXT", "Tên người giao hàng"], ["loai_kenh_nguoi_giao_hang", "TEXT", "Loại kênh người giao hàng"], ["thanh_vien_kenh_nguoi_giao_hang", "TEXT", "Thành viên kênh người giao hàng"], ["phong_ban_hang_ql_nv_giao_hang", "TEXT", "Phòng bán hàng QL NV giao hàng"], ["tinh_ql_nv_giao_hang", "TEXT", "Tỉnh QL NV giao hàng"], ["registermethod_dk_tttb_truoc_dong_kit", "TEXT", "RegisterMethod ĐK TTTB trước đóng KIT"], ["ma_goi_bundle", "TEXT", "Mã gói Bundle"], ["doanh_thu_goi_bundle", "TEXT", "Doanh thu gói Bundle"], ["chu_ky_goi_bundle", "TEXT", "Chu kỳ gói Bundle"], ["san_pham", "TEXT", "SAN_PHAM"], ["don_vi_chu_ky", "TEXT", "DON_VI_CHU_KY"], ["gia_goi_cuoc", "TEXT", "GIA_GOI_CUOC"], ["user_ghi_nhan_dtcp", "TEXT", "User ghi nhận DTCP"], ["ma_hrm_user_ghi_nhan_dtcp", "TEXT", "Mã HRM user ghi nhận DTCP"], ["trang_thai_tb_dong_kit", "TEXT", "Trạng thái TB đóng KIT"], ["ma_tinh_xuat_ban", "TEXT", "Mã tỉnh xuất bán"], ["so_dt_lien_he_thu_2", "TEXT", "Số ĐT liên hệ thứ 2"], ["user_phe_duyet_video_call", "TEXT", "user phê duyệt Video Call"], ["ma_kbh", "TEXT", "Mã KBH"]] },
        { code: "BRIS_P03", name: "Số liệu biểu di động trả sau PTM (BRIS P03)", prefix: "BRIS_P03", phone: "thue_bao", columns: [["stt", "TEXT", "STT"], ["ma_don_vi_dtcp", "TEXT", "Mã đơn vị (DTCP)"], ["don_vi_dtcp", "TEXT", "Đơn vị (DTCP)"], ["phong_bh_dtcp", "TEXT", "Phòng BH (DTCP)"], ["to_ban_hang_dtcp", "TEXT", "Tổ bán hàng (DTCP)"], ["thue_bao", "TEXT", "Thuê bao"], ["ma_nguoi_gt", "TEXT", "Mã Người GT"], ["ho_ten_nguoi_gt", "TEXT", "Họ tên người GT"], ["loai_kenh_nguoi_gt", "TEXT", "Loại kênh người GT"], ["thanh_vien_kenh_nguoi_gt", "TEXT", "Thành viên kênh người GT"], ["user_hoan_thien_hop_dong", "TEXT", "User hoàn thiện hợp đồng"], ["ma_hrm_nguoi_hoan_thien_lap_hop_dong", "TEXT", "Mã HRM người hoàn thiện lập hợp đồng"], ["ho_va_ten_nguoi_hoan_thien_lap_hop_dong", "TEXT", "Họ và tên người hoàn thiện lập hợp đồng"], ["loai_kenh_dtcp", "TEXT", "Loại kênh (DTCP)"], ["thanh_vien_kenh_dtcp", "TEXT", "Thành viên kênh (DTCP)"], ["loai_kenh_user_hoan_thien_hop_dong", "TEXT", "Loại kênh user hoàn thiện hợp đồng"], ["thanh_vien_kenh_user_hoan_thien_hop_dong", "TEXT", "Thành viên kênh user hoàn thiện hợp đồng"], ["diem_cham_tiep_thi", "TEXT", "Điểm chạm tiếp thị"], ["loai_hm", "TEXT", "Loại HM"], ["ngay_hoan_thanh", "TEXT", "Ngày hoàn thành"], ["ma_nv_ctv_tiep_thi_tb", "TEXT", "Mã NV/CTV tiếp thị TB"], ["ho_ten_nv_ctv_tiep_thi_tb", "TEXT", "Họ tên NV/CTV tiếp thị TB"], ["ma_nv_quan_ly_nv_ctv_tiep_thi_tb", "TEXT", "Mã NV quản lý NV/CTV tiếp thị TB"], ["ho_ten_nv_quan_ly", "TEXT", "Họ tên NV quản lý"], ["loai_kenh_tiep_thi_tb", "TEXT", "Loại kênh tiếp thị TB"], ["thanh_vien_kenh_tiep_thi_tb", "TEXT", "Thành viên kênh tiếp thị TB"], ["don_vi_tiep_thi_tb", "TEXT", "Đơn vị tiếp thị TB"], ["phong_ban_hang_tiep_thi_tb", "TEXT", "Phòng bán hàng tiếp thị TB"], ["to_ban_hang_tiep_thi_tb", "TEXT", "Tổ bán hàng tiếp thị TB"], ["goi_cuoc", "TEXT", "Gói cước"], ["user_dang_ky_goi", "TEXT", "User đăng ký gói"], ["doanh_thu_hoa_mang", "TEXT", "Doanh thu hòa mạng"], ["loai_tb", "TEXT", "Loại TB"], ["ezcom", "TEXT", "EZCOM"], ["khdn", "TEXT", "KHDN"], ["mnp", "TEXT", "MNP"], ["s2t_6t", "TEXT", "S2T_6T"], ["doanh_thu_goi", "TEXT", "Doanh thu gói"], ["tong_cuoc_phat_sinh_cuoc_trong_goi_va_cuoc_ngoai_goi", "TEXT", "Tổng cước phát sinh (Cước trong gói và cước ngoài gói)"], ["no_cuoc", "TEXT", "Nợ cước"], ["chi_tra", "TEXT", "Chi trả"], ["tien_khuyen_khich", "TEXT", "Tiền khuyến khích"], ["so_dien_thoai_nguoi_tiep_thi", "TEXT", "Số điện thoại người tiếp thị"], ["loai_the_sim", "TEXT", "Loại thẻ SIM"], ["hinh_thuc_thanh_toan", "TEXT", "Hình thức thanh toán"], ["ma_dhsx", "TEXT", "Mã ĐHSX"], ["ma_hrm_nhan_vien_tao_don_hang", "TEXT", "Mã HRM nhân viên tạo đơn hàng"], ["ten_nhan_vien_tao_don_hang", "TEXT", "Tên nhân viên tạo đơn hàng"], ["thanh_vien_kenh_nhan_vien_tao_don_hang", "TEXT", "Thành viên kênh nhân viên tạo đơn hàng"], ["pbh_quan_ly_nguoi_tao_don_hang", "TEXT", "PBH quản lý người tạo đơn hàng"], ["tinh_quan_ly_nhan_vien_tao_don_hang", "TEXT", "Tỉnh quản lý nhân viên tạo đơn hàng"], ["nhom_loai_khach_hang", "TEXT", "Nhóm loại khách hàng"], ["ma_nguoi_giao_hang", "TEXT", "Mã người giao hàng"], ["ten_nguoi_giao_hang", "TEXT", "Tên người giao hàng"], ["loai_kenh_nguoi_giao_hang", "TEXT", "Loại kênh người giao hàng"], ["thanh_vien_kenh_nguoi_giao_hang", "TEXT", "Thành viên kênh người giao hàng"], ["phong_ban_hang_ql_nv_giao_hang", "TEXT", "Phòng bán hàng QL NV giao hàng"], ["tinh_ql_nv_giao_hang", "TEXT", "Tỉnh QL NV giao hàng"], ["user_ghi_nhan_dtcp", "TEXT", "User ghi nhận (DTCP)"], ["ma_hrm_user_ghi_nhan_dtcp", "TEXT", "Mã HRM user ghi nhận (DTCP)"], ["ma_kbh", "TEXT", "Mã KBH"]] },
        { code: "BRIS_P04", name: "Số liệu biểu TB di động mua gói (BRIS P04)", prefix: "BRIS_P04", phone: "so_tb", columns: [["stt", "TEXT", "STT"], ["ma_don_vi", "TEXT", "Mã đơn vị"], ["don_vi", "TEXT", "Đơn vị"], ["phong_bh", "TEXT", "Phòng BH"], ["to_bh", "TEXT", "Tổ BH"], ["so_tb", "TEXT", "Số TB"], ["ngay_kich_hoat", "TEXT", "Ngày kích hoạt"], ["loai_thue_bao_thang", "TEXT", "Loại thuê bao (tháng)"], ["loai_thue_bao_nam", "TEXT", "Loại thuê bao (Năm)"], ["ma_don_hang", "TEXT", "Mã đơn hàng"], ["ma_goi", "TEXT", "Mã gói"], ["chu_ky_goi", "TEXT", "Chu kỳ gói"], ["doanh_thu_ban_goi", "TEXT", "Doanh thu bán gói"], ["doanh_thu_ban_goi_phan_ky", "TEXT", "Doanh thu bán gói phân kỳ"], ["ngay_dang_ky_gia_han", "TEXT", "Ngày đăng ký/ gia hạn"], ["gia_goi_cuoc_thang", "TEXT", "Giá gói cước tháng"], ["loai_giao_dich", "TEXT", "Loại giao dịch"], ["hinh_thuc_thue_bao", "TEXT", "Hình thức thuê bao"], ["user_kenh_ban", "TEXT", "User kênh bán"], ["ho_ten_kenh_ban", "TEXT", "Họ tên kênh bán"], ["loai_kenh_ban", "TEXT", "Loại kênh bán"], ["thanh_vien_kenh_ban", "TEXT", "Thành viên kênh bán"], ["ma_hrm_nv_ban_goi_nv_quan_ly_kenh_ban", "TEXT", "Mã HRM NV bán gói/ NV quản lý kênh bán"], ["ho_ten_nv_ban_goi_nv_quan_ly_kenh_ban", "TEXT", "Họ tên NV bán gói/ NV quản lý kênh bán"], ["thu_lao_tam_tinh", "TEXT", "Thù lao tạm tính"], ["cong_cu_ban_goi", "TEXT", "Công cụ bán gói"], ["don_vi_psc_5917", "TEXT", "Đơn vị PSC (5917)"], ["phong_ban_hang_psc_5917", "TEXT", "Phòng bán hàng PSC (5917)"], ["loai_goi", "TEXT", "Loại gói"], ["thue_bao_hvc", "TEXT", "Thuê bao HVC"], ["loai_gd_ghep_ob_gia_han", "TEXT", "Loại GD ghép OB gia hạn"], ["loai_kenh_online", "TEXT", "Loại kênh online"], ["to_chuc_chuoi_online", "TEXT", "Tổ chức/chuỗi online"], ["don_vi_phat_trien_to_chuc_chuoi_online", "TEXT", "Đơn vị phát triển tổ chức/chuỗi online"], ["loai_hinh_to_chuc_chuoi_online", "TEXT", "Loại hình tổ chức chuỗi online"], ["kenh_ban_online", "TEXT", "Kênh bán online"], ["hinh_thuc_ban", "TEXT", "Hình thức bán"]] },
      ];
      const brisTypeOf = (code) => BRIS_TYPES.find((t) => t.code === code) || null;
      const normBrisHdr = (x) => String(x == null ? "" : x).toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d").replace(/[^a-z0-9]/g, "");
      if (path === "/api/bris/types" && method === "GET") {
        if (!isAdminLike && !me.can_import && !hasModuleExplicit(me, "import")) return err("Tai khoan khong co quyen import du lieu", 403);
        if (!hasModule(me, "import")) return err("Tai khoan khong co quyen su dung module Quan ly du lieu dau vao", 403);
        return json({ ok: true, types: BRIS_TYPES.map((t) => ({ code: t.code, name: t.name, prefix: t.prefix, phone: t.phone, columns: t.columns.map(([key, type, label]) => ({ key, type, label })) })) });
      }
      if (path === "/api/bris/tables" && method === "GET") {
        if (!isAdminLike && !me.can_import && !hasModuleExplicit(me, "import")) return err("Tai khoan khong co quyen import du lieu", 403);
        if (!hasModule(me, "import")) return err("Tai khoan khong co quyen su dung module Quan ly du lieu dau vao", 403);
        const out = [];
        for (const t of BRIS_TYPES) {
          for (const name of await listMonthlyTables(env, t.prefix)) {
            const c = await env.DB.prepare('SELECT COUNT(*) n FROM "' + name + '"').first();
            out.push({ table: name, code: t.code, name: t.name, rows: c ? c.n : 0, locked: await isTableLocked(env, name), last_import_at: await lastImportAt(env, name) });
          }
        }
        out.sort((a, b) => a.table.localeCompare(b.table));
        return json({ ok: true, tables: out });
      }
      if (path === "/api/bris/tables" && method === "DELETE") {
        if (!isAdmin) return err("Chi admin moi duoc xoa bang du lieu di dong PTM", 403);
        const name = String(url.searchParams.get("name") || "").trim();
        if (!/^BRIS_P0[134]_\d{6}$/.test(name)) return err("Ten bang khong hop le", 422);
        await env.DB.prepare('DROP TABLE IF EXISTS "' + name + '"').run();
        return json({ ok: true, table: name });
      }
      if (path === "/api/bris/import" && method === "POST") {
        if (!isAdminLike && !me.can_import && !hasModuleExplicit(me, "import")) return err("Tai khoan khong co quyen import du lieu", 403);
        if (!hasModule(me, "import")) return err("Tai khoan khong co quyen su dung module Quan ly du lieu dau vao", 403);
        const b = await readBody(request);
        const t = brisTypeOf(String(b.type || ""));
        if (!t) return err("Loai bieu BRIS khong hop le", 422);
        const mode = b.mode === "replace" ? "replace" : b.mode === "create" ? "create" : "update";
        const thang = Number(b.thang);
        const nam = Number(b.nam);
        if (!thang || thang < 1 || thang > 12 || !nam || nam < 2000 || nam > 2100) return err("Thang/nam import khong hop le", 422);
        const columns = t.columns.map(([n, ty]) => [n, ty]);
        const colNames = columns.map(([n]) => n);
        const labelToIdx = new Map();
        t.columns.forEach(([, , label], idx) => { const nk = normBrisHdr(label); if (!labelToIdx.has(nk)) labelToIdx.set(nk, idx); });
        const colIndex = colNames.map(() => -1);
        const fileHeaders = Array.isArray(b.headers) ? b.headers.map((h) => String(h == null ? "" : h)) : [];
        const skippedHeaders = [];
        const dupHeaders = [];
        fileHeaders.forEach((h, i) => {
          const ci = labelToIdx.get(normBrisHdr(h));
          if (ci === undefined) { if (String(h).trim() !== "") skippedHeaders.push(h); return; }
          if (colIndex[ci] === -1) colIndex[ci] = i;
          else if (String(h).trim() !== "") dupHeaders.push(h);
        });
        const mappedCols = colIndex.filter((i) => i >= 0).length;
        if (!mappedCols) return err("Khong co cot nao trong file khop voi dinh nghia bieu " + t.code + ". Hay kiem tra lai hang tieu de cua file.", 422);
        const phoneIdx = colNames.indexOf(t.phone);
        if (colIndex[phoneIdx] < 0) return err("File thieu cot bat buoc '" + t.columns[phoneIdx][2] + "'. Hay kiem tra lai hang tieu de cua file.", 422);
        const rawRows = Array.isArray(b.rows) ? b.rows : [];
        const rows = [];
        let skippedEmptyPhone = 0;
        let skippedNotPtm = 0;
        // Rieng P04 (09/12/2026): chi import dong co "Loai thue bao (thang)" = PTM.
        let ptmIdx = -1;
        if (t.code === "BRIS_P04") {
          ptmIdx = colNames.indexOf("loai_thue_bao_thang");
          if (ptmIdx < 0 || colIndex[ptmIdx] < 0) return err("File thieu cot bat buoc 'Loai thue bao (thang)' — bieu P04 chi import dong co gia tri PTM o cot nay.", 422);
        }
        for (const row of rawRows) {
          if (!Array.isArray(row) || !row.some((v) => v !== null && v !== undefined && String(v).trim() !== "")) continue;
          if (!String(row[colIndex[phoneIdx]] ?? "").trim()) { skippedEmptyPhone++; continue; }
          if (ptmIdx >= 0 && String(row[colIndex[ptmIdx]] ?? "").trim().toUpperCase() !== "PTM") { skippedNotPtm++; continue; }
          rows.push(row);
        }
        if (!rows.length) return err("Khong co dong du lieu nao de import" + (t.code === "BRIS_P04" && skippedNotPtm > 0 ? " (co " + skippedNotPtm + " dong khong phai PTM da bi bo qua" + (skippedEmptyPhone ? ", " + skippedEmptyPhone + " dong thieu " + t.columns[phoneIdx][2] : "") + ")" : " (cac dong deu thieu " + t.columns[phoneIdx][2] + ")") + ".", 422);
        const table = monthTableName(t.prefix, nam + "-" + String(thang).padStart(2, "0"));
        if (mode === "replace" && !isAdmin) {
          const locked = await isTableLocked(env, table);
          if (locked) return err("Bang du lieu " + table + " dang bi khoa thay the. Chi admin moi duoc thay the du lieu cua bang nay. Lien he admin de mo khoa neu can.", 403);
        }
        if (mode === "create") {
          const ex = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name = ?").bind(table).first();
          if (ex) return err("Bang du lieu " + table + " da ton tai. Hay dung che do 'Cap nhat' de nap them du lieu, hoac 'Thay the' de xoa du lieu cu va nap lai tu dau.", 409);
        }
        if (mode === "replace") {
          await env.DB.prepare('DROP TABLE IF EXISTS "' + table + '"').run();
        }
        await env.DB.prepare(createTableSQL(table, columns)).run();
        await ensureListColumns(env, table, columns);
        const sql =
          'INSERT INTO "' + table + '" (' + colNames.map((n) => '"' + n + '"').join(", ") +
          ", imported_by) VALUES (" + colNames.map(() => "?").join(", ") + ", ?)";
        let inserted = 0;
        const CHUNK = 100;
        for (let i = 0; i < rows.length; i += CHUNK) {
          const batch = rows.slice(i, i + CHUNK).map((row) => {
            const vals = colNames.map((n, idx) => {
              const v = colIndex[idx] >= 0 ? row[colIndex[idx]] : undefined;
              return toText(v);
            });
            vals.push(me.username);
            return env.DB.prepare(sql).bind(...vals);
          });
          await env.DB.batch(batch);
          inserted += batch.length;
        }
        return json({ ok: true, table, type: t.code, inserted, skipped_empty_phone: skippedEmptyPhone, skipped_not_ptm: skippedNotPtm, mode, mapped_cols: mappedCols, total_cols: colNames.length, skipped_headers: skippedHeaders.slice(0, 10), dup_headers: dupHeaders.slice(0, 10) });
      }

      // ---- Tram BTS (module 5.13/5.14 + ban do kenh ban, 08/12/2026) ----
      // 5.13: moi thang 1 bang BTS_MMYYYY (16 cot). 1 dong = 1 NE/cell;
      // 1 MA_CSHT = 1 tram vat ly (nhieu dong NE). 5.14: luu luong theo
      // thang, moi loai 1 bang BTS_LL3G/4G/5G_MMYYYY. Map cot THEO TEN
      // (chuan hoa bo dau + bo phan trong ()/[]). Dong thieu MA_CSHT bi bo
      // qua + dem. 3 che do nhu BRIS/CSKBH (Tao moi/Cap nhat/Thay the),
      // khoa bang thang truoc nhu cac bang thang khac. Ban do lay thang
      // BTS MOI NHAT lam mac dinh (tu dong dong bo khi import thang moi).
      const BTS_PREFIX = "BTS";
      const BTS_COLUMNS = [
        ["huyen_thi", "TEXT", "HUYEN_THI"], ["dia_ban", "TEXT", "DIA_BAN"], ["ma_csht", "TEXT", "MA_CSHT"],
        ["site_name", "TEXT", "SITE_NAME"], ["phuong_xa", "TEXT", "54 Phường xã"], ["long", "REAL", "Long"],
        ["lat", "REAL", "Lat"], ["bts_id", "TEXT", "BTS_ID"], ["province_name", "TEXT", "PROVINCE_NAME"],
        ["district_name", "TEXT", "DISTRICT_NAME"], ["precinct_name", "TEXT", "PRECINCT_NAME"],
        ["address", "TEXT", "ADDRESS"], ["lac", "TEXT", "LAC"], ["bts_name", "TEXT", "BTS_NAME"],
        ["ne_type", "TEXT", "NE_TYPE"], ["staff_code", "TEXT", "STAFF_CODE"],
      ];
      // trafficCol = cot luu luong dung de tinh tong GB cua tram (map vao ban do + danh gia LL thap).
      const BTS_LL_TYPES = [
        { code: "BTS_LL3G", name: "Lưu lượng 3G", prefix: "BTS_LL3G", trafficCol: "ps_total_gb", columns: [
          ["thoi_gian", "TEXT", "Thời gian"], ["node_b", "TEXT", "Node B"], ["hang", "TEXT", "Hãng"], ["nhom_tram", "TEXT", "Nhóm trạm"], ["rnc", "TEXT", "RNC"],
          ["cs_total_erl", "REAL", "CS_Total Traffic [Erl]"], ["ps_total_gb", "REAL", "PS_Total Traffic [GB]"], ["ma_csht", "TEXT", "Mã CSHT"], ["longtitude", "REAL", "Longtitude"], ["latitude", "REAL", "Latitude"],
        ] },
        { code: "BTS_LL4G", name: "Lưu lượng 4G", prefix: "BTS_LL4G", trafficCol: "ps_total_gb", columns: [
          ["thoi_gian", "TEXT", "Thời gian"], ["enodeb_name", "TEXT", "ENODEB_NAME"], ["hang", "TEXT", "Hãng"], ["nhom_tram", "TEXT", "Nhóm trạm"], ["rnc", "TEXT", "RNC"],
          ["ps_total_gb", "REAL", "4G PS_Total Traffic [GB]"], ["volte_traffic_erl", "REAL", "VOLTE_TRAFFIC_ERL"], ["ma_csht", "TEXT", "Mã CSHT"], ["longtitude", "REAL", "Longtitude"], ["latitude", "REAL", "Latitude"],
        ] },
        { code: "BTS_LL5G", name: "Lưu lượng 5G", prefix: "BTS_LL5G", trafficCol: "traffic_volume_gb", columns: [
          ["thoi_gian", "TEXT", "Thời gian"], ["gnodeb_name", "TEXT", "GNODEB_NAME"], ["hang", "TEXT", "Hãng"], ["nhom_tram", "TEXT", "Nhóm trạm"], ["rnc", "TEXT", "RNC"],
          ["ul_traffic_gb", "REAL", "UL Traffic Volume (GB)"], ["dl_traffic_gb", "REAL", "DL Traffic Volume (GB)"], ["traffic_volume_gb", "REAL", "Traffic Volume (GB)"], ["ma_csht", "TEXT", "Mã CSHT"], ["longtitude", "REAL", "Longtitude"], ["latitude", "REAL", "Latitude"],
        ] },
      ];
      const btsLlTypeOf = (code) => BTS_LL_TYPES.find((t) => t.code === code) || null;
      const normBtsHdr = (x) => String(x == null ? "" : x).normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d").replace(/Đ/g, "D").toLowerCase().replace(/\([^)]*\)/g, "").replace(/[^a-z0-9]/g, "");
      // Parse so luu luong: o so Excel truyen thang; o text co the la "62.35"
      // (dau . la thap phan) hoac "150.000" (dau . la hang nghin, dinh dang VN)
      // hoac "1.234,56". Dung chung logic toNumberTtcskh, KHONG dung toNumber
      // (toNumber luon hieu dau . la hang nghin nen bien "62.35" thanh 6235).
      const toNumberBts = (v) => {
        if (v === null || v === undefined || v === "") return 0;
        if (typeof v === "number") return Number.isNaN(v) ? 0 : v;
        let str = String(v).trim().replace(/%/g, "").replace(/\s+/g, "");
        if (!str) return 0;
        if (str.includes(",")) return toNumber(str);
        if (/^-?\d{1,3}(\.\d{3})+$/.test(str)) return toNumber(str);
        const n = parseFloat(str.replace(/[^0-9.\-]/g, ""));
        return Number.isNaN(n) ? 0 : n;
      };
      const btsTableExists = async (env, name) => !!(await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name = ?").bind(name).first());
      const btsMonths = async (env) => {
        const names = (await listMonthlyTables(env, BTS_PREFIX)).filter((n) => /^BTS_\d{6}$/.test(n));
        return names.map((n) => tableMonthKey(n)).filter(Boolean).sort();
      };
      const btsLatestMonth = async (env) => { const ms = await btsMonths(env); return ms.length ? ms[ms.length - 1] : ""; };
      // D1 tra toi da 1000 dong/lan truy van: doc phan trang theo OFFSET.
      async function btsPagedAll(env, sql, binds) {
        const out = [];
        let off = 0;
        for (;;) {
          const r = await env.DB.prepare(sql + " LIMIT 1000 OFFSET ?").bind(...binds, off).all();
          const rows = r.results || [];
          out.push(...rows);
          if (rows.length < 1000) break;
          off += 1000;
        }
        return out;
      }
      // Ghi cac dong da map cot vao bang thang (khoa/replace/create giong BRIS).
      async function btsDoImport(env, me, isAdmin, columns, table, mode, rows, colIndex, numericCols, numFn) {
        if (mode === "replace" && !isAdmin) {
          const locked = await isTableLocked(env, table);
          if (locked) return { error: "Bang du lieu " + table + " dang bi khoa thay the. Chi admin moi duoc thay the du lieu cua bang nay. Lien he admin de mo khoa neu can.", status: 403 };
        }
        if (mode === "create") {
          const ex = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name = ?").bind(table).first();
          if (ex) return { error: "Bang du lieu " + table + " da ton tai. Hay dung che do 'Cap nhat' de nap them du lieu, hoac 'Thay the' de xoa du lieu cu va nap lai tu dau.", status: 409 };
        }
        if (mode === "replace") {
          await env.DB.prepare('DROP TABLE IF EXISTS "' + table + '"').run();
        }
        await env.DB.prepare(createTableSQL(table, columns)).run();
        await ensureListColumns(env, table, columns);
        const colNames = columns.map(([n]) => n);
        const sql = 'INSERT INTO "' + table + '" (' + colNames.map((n) => '"' + n + '"').join(", ") + ", imported_by) VALUES (" + colNames.map(() => "?").join(", ") + ", ?)";
        let inserted = 0;
        const CHUNK = 100;
        for (let i = 0; i < rows.length; i += CHUNK) {
          const batch = rows.slice(i, i + CHUNK).map((row) => {
            const vals = colNames.map((n, idx) => {
              const v = colIndex[idx] >= 0 ? row[colIndex[idx]] : undefined;
              return numericCols.has(n) ? numFn(v) : toText(v);
            });
            vals.push(me.username);
            return env.DB.prepare(sql).bind(...vals);
          });
          await env.DB.batch(batch);
          inserted += batch.length;
        }
        return { inserted };
      }
      // Map tieu de file -> vi tri cot DB theo ten chuan hoa (cot trung: lay cot dau).
      const btsMapColumns = (columns, fileHeaders) => {
        const labelToIdx = new Map();
        columns.forEach(([, , label], idx) => { const nk = normBtsHdr(label); if (!labelToIdx.has(nk)) labelToIdx.set(nk, idx); });
        const colIndex = columns.map(() => -1);
        const skippedHeaders = [];
        (fileHeaders || []).forEach((h, i) => {
          const ci = labelToIdx.get(normBtsHdr(h));
          if (ci === undefined) { if (String(h).trim() !== "") skippedHeaders.push(h); return; }
          if (colIndex[ci] === -1) colIndex[ci] = i;
        });
        return { colIndex, mappedCols: colIndex.filter((i) => i >= 0).length, skippedHeaders };
      };
      const btsRequireImport = () => {
        if (!isAdminLike && !me.can_import && !hasModuleExplicit(me, "import")) return err("Tai khoan khong co quyen import du lieu", 403);
        if (!hasModule(me, "import")) return err("Tai khoan khong co quyen su dung module Quan ly du lieu dau vao", 403);
        return null;
      };
      if (path === "/api/bts/tables" && method === "GET") {
        const e0 = btsRequireImport(); if (e0) return e0;
        const out = [];
        for (const name of (await listMonthlyTables(env, BTS_PREFIX)).filter((n) => /^BTS_\d{6}$/.test(n))) {
          const c = await env.DB.prepare('SELECT COUNT(*) n FROM "' + name + '"').first();
          out.push({ table: name, code: BTS_PREFIX, name: "Danh sách trạm BTS", rows: c ? c.n : 0, locked: await isTableLocked(env, name), last_import_at: await lastImportAt(env, name) });
        }
        out.sort((a, b) => a.table.localeCompare(b.table));
        return json({ ok: true, tables: out });
      }
      if (path === "/api/bts/tables" && method === "DELETE") {
        if (!isAdmin) return err("Chi admin moi duoc xoa bang du lieu tram BTS", 403);
        const name = String(url.searchParams.get("name") || "").trim();
        if (!/^BTS_\d{6}$/.test(name)) return err("Ten bang khong hop le", 422);
        await env.DB.prepare('DROP TABLE IF EXISTS "' + name + '"').run();
        return json({ ok: true, table: name });
      }
      if (path === "/api/bts/import" && method === "POST") {
        const e0 = btsRequireImport(); if (e0) return e0;
        const b = await readBody(request);
        const mode = b.mode === "replace" ? "replace" : b.mode === "create" ? "create" : "update";
        const thang = Number(b.thang);
        const nam = Number(b.nam);
        if (!thang || thang < 1 || thang > 12 || !nam || nam < 2000 || nam > 2100) return err("Thang/nam import khong hop le", 422);
        const columns = BTS_COLUMNS.map(([n, t]) => [n, t]);
        const colNames = columns.map(([n]) => n);
        const fileHeaders = Array.isArray(b.headers) ? b.headers.map((h) => String(h == null ? "" : h)) : [];
        const { colIndex, mappedCols, skippedHeaders } = btsMapColumns(BTS_COLUMNS, fileHeaders);
        if (!mappedCols) return err("Khong co cot nao trong file khop voi dinh nghia bang tram BTS. Hay kiem tra lai hang tieu de cua file.", 422);
        const maIdx = colNames.indexOf("ma_csht");
        if (colIndex[maIdx] < 0) return err("File thieu cot bat buoc 'MA_CSHT'. Hay kiem tra lai hang tieu de cua file.", 422);
        const rawRows = Array.isArray(b.rows) ? b.rows : [];
        const rows = [];
        let skippedEmptyMa = 0;
        for (const row of rawRows) {
          if (!Array.isArray(row) || !row.some((v) => v !== null && v !== undefined && String(v).trim() !== "")) continue;
          if (!String(row[colIndex[maIdx]] ?? "").trim()) { skippedEmptyMa++; continue; }
          rows.push(row);
        }
        if (!rows.length) return err("Khong co dong du lieu nao de import (cac dong deu thieu MA_CSHT).", 422);
        const table = monthTableName(BTS_PREFIX, nam + "-" + String(thang).padStart(2, "0"));
        const numericCols = new Set(columns.filter(([, t]) => t === "REAL").map(([n]) => n));
        const res = await btsDoImport(env, me, isAdmin, columns, table, mode, rows, colIndex, numericCols, toNumberBts);
        if (res.error) return err(res.error, res.status);
        return json({ ok: true, table, type: BTS_PREFIX, inserted: res.inserted, skipped_empty_ma: skippedEmptyMa, mode, mapped_cols: mappedCols, total_cols: colNames.length, skipped_headers: skippedHeaders.slice(0, 10) });
      }
      if (path === "/api/bts-ll/tables" && method === "GET") {
        const e0 = btsRequireImport(); if (e0) return e0;
        const out = [];
        for (const t of BTS_LL_TYPES) {
          for (const name of await listMonthlyTables(env, t.prefix)) {
            const c = await env.DB.prepare('SELECT COUNT(*) n FROM "' + name + '"').first();
            out.push({ table: name, code: t.code, name: t.name, rows: c ? c.n : 0, locked: await isTableLocked(env, name), last_import_at: await lastImportAt(env, name) });
          }
        }
        out.sort((a, b) => a.table.localeCompare(b.table));
        return json({ ok: true, tables: out });
      }
      if (path === "/api/bts-ll/tables" && method === "DELETE") {
        if (!isAdmin) return err("Chi admin moi duoc xoa bang du lieu luu luong tram BTS", 403);
        const name = String(url.searchParams.get("name") || "").trim();
        if (!/^BTS_LL[345]G_\d{6}$/.test(name)) return err("Ten bang khong hop le", 422);
        await env.DB.prepare('DROP TABLE IF EXISTS "' + name + '"').run();
        return json({ ok: true, table: name });
      }
      if (path === "/api/bts-ll/import" && method === "POST") {
        const e0 = btsRequireImport(); if (e0) return e0;
        const b = await readBody(request);
        const t = btsLlTypeOf(String(b.type || ""));
        if (!t) return err("Loai luu luong khong hop le (BTS_LL3G / BTS_LL4G / BTS_LL5G)", 422);
        const mode = b.mode === "replace" ? "replace" : b.mode === "create" ? "create" : "update";
        const thang = Number(b.thang);
        const nam = Number(b.nam);
        if (!thang || thang < 1 || thang > 12 || !nam || nam < 2000 || nam > 2100) return err("Thang/nam import khong hop le", 422);
        const columns = t.columns.map(([n, ty]) => [n, ty]);
        const colNames = columns.map(([n]) => n);
        const fileHeaders = Array.isArray(b.headers) ? b.headers.map((h) => String(h == null ? "" : h)) : [];
        const { colIndex, mappedCols, skippedHeaders } = btsMapColumns(t.columns, fileHeaders);
        if (!mappedCols) return err("Khong co cot nao trong file khop voi dinh nghia bang " + t.name + ". Hay kiem tra lai hang tieu de cua file.", 422);
        const maIdx = colNames.indexOf("ma_csht");
        if (colIndex[maIdx] < 0) return err("File thieu cot bat buoc 'Mã CSHT'. Hay kiem tra lai hang tieu de cua file.", 422);
        const rawRows = Array.isArray(b.rows) ? b.rows : [];
        const rows = [];
        let skippedEmptyMa = 0;
        for (const row of rawRows) {
          if (!Array.isArray(row) || !row.some((v) => v !== null && v !== undefined && String(v).trim() !== "")) continue;
          if (!String(row[colIndex[maIdx]] ?? "").trim()) { skippedEmptyMa++; continue; }
          rows.push(row);
        }
        if (!rows.length) return err("Khong co dong du lieu nao de import (cac dong deu thieu Mã CSHT).", 422);
        const table = monthTableName(t.prefix, nam + "-" + String(thang).padStart(2, "0"));
        const numericCols = new Set(columns.filter(([, ty]) => ty === "REAL").map(([n]) => n));
        const res = await btsDoImport(env, me, isAdmin, columns, table, mode, rows, colIndex, numericCols, toNumberBts);
        if (res.error) return err(res.error, res.status);
        return json({ ok: true, table, type: t.code, inserted: res.inserted, skipped_empty_ma: skippedEmptyMa, mode, mapped_cols: mappedCols, total_cols: colNames.length, skipped_headers: skippedHeaders.slice(0, 10) });
      }
      // ---- Danh sach tram BTS cho ban do (1 tram = 1 MA_CSHT) + luu luong thang ----
      // traffic: g3 = SUM(PS_Total Traffic [GB]) tu BTS_LL3G, g4 = SUM(4G PS_Total
      // Traffic [GB]) tu BTS_LL4G, g5 = SUM(Traffic Volume (GB)) tu BTS_LL5G.
      // Bang luu luong thieu hoac tram khong co dong -> thanh phan do = null;
      // total = tong cac thanh phan khong null; ca 3 null -> traffic = null.
      if (path === "/api/bts-map" && method === "GET") {
        if (!hasModule(me, "channelmap")) return err("Tai khoan khong co quyen xem ban do kenh ban", 403);
        const months = await btsMonths(env);
        let thang = String(url.searchParams.get("thang") || "");
        if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(thang) || !months.includes(thang)) thang = months.length ? months[months.length - 1] : "";
        if (!thang) return json({ ok: true, thang: "", months: [], stations: [] });
        const table = monthTableName(BTS_PREFIX, thang);
        const rows = await btsPagedAll(env, 'SELECT ma_csht, MIN(NULLIF(site_name, \'\')) AS site_name, MIN(NULLIF(dia_ban, \'\')) AS dia_ban, MIN(NULLIF(phuong_xa, \'\')) AS phuong_xa, MIN("long") AS lng, MIN(lat) AS lat, MIN(NULLIF(address, \'\')) AS address, GROUP_CONCAT(DISTINCT ne_type) AS ne_types FROM "' + table + '" GROUP BY ma_csht ORDER BY ma_csht', []);
        const tr = {};
        for (const t of BTS_LL_TYPES) {
          const tt = monthTableName(t.prefix, thang);
          if (!(await btsTableExists(env, tt))) { tr[t.code] = null; continue; }
          const m = new Map();
          for (const r of await btsPagedAll(env, 'SELECT ma_csht, SUM("' + t.trafficCol + '") AS s FROM "' + tt + '" GROUP BY ma_csht', [])) {
            m.set(String(r.ma_csht), r.s == null ? null : Number(r.s));
          }
          tr[t.code] = m;
        }
        const stations = rows.map((r) => {
          const key = String(r.ma_csht);
          const g3 = tr.BTS_LL3G && tr.BTS_LL3G.has(key) ? tr.BTS_LL3G.get(key) : null;
          const g4 = tr.BTS_LL4G && tr.BTS_LL4G.has(key) ? tr.BTS_LL4G.get(key) : null;
          const g5 = tr.BTS_LL5G && tr.BTS_LL5G.has(key) ? tr.BTS_LL5G.get(key) : null;
          const vals = [g3, g4, g5].filter((v) => v !== null && v !== undefined);
          const traffic = vals.length ? { g3, g4, g5, total: vals.reduce((a, b) => a + b, 0) } : null;
          return { ma_csht: r.ma_csht, site_name: r.site_name || "", dia_ban: r.dia_ban || "", phuong_xa: r.phuong_xa || "", long: r.lng, lat: r.lat, address: r.address || "", ne_types: (r.ne_types ? String(r.ne_types).split(",") : []).filter(Boolean), traffic };
        });
        return json({ ok: true, thang, months, stations });
      }
      // ---- Tong luu luong theo tram theo thang (phuc vu danh gia LL thap) ----
      // Moi thang: neu KHONG co bang luu luong nao (3G/4G/5G) -> thang do bi
      // bo qua (totals[thang] = null); neu co it nhat 1 bang -> tram co tong
      // = SUM 3 loai (bang thieu dong gop 0, tram khong co dong nao -> 0).
      // Vu tru tram = hop cac MA_CSHT trong bang BTS + bang luu luong cua
      // cac thang duoc chon.
      if (path === "/api/bts-traffic" && method === "GET") {
        if (!hasModule(me, "channelmap")) return err("Tai khoan khong co quyen xem ban do kenh ban", 403);
        const months = [...new Set(String(url.searchParams.get("months") || "").split(",").map((s) => s.trim()).filter((s) => /^\d{4}-(0[1-9]|1[0-2])$/.test(s)))].sort().slice(0, 12);
        if (!months.length) return err("Thieu danh sach thang (months=YYYY-MM,...)", 422);
        const meta = new Map();
        const monthInfo = [];
        const totalsByMonth = {};
        for (const m of months) {
          const bt = monthTableName(BTS_PREFIX, m);
          if (await btsTableExists(env, bt)) {
            for (const r of await btsPagedAll(env, 'SELECT ma_csht, MIN(NULLIF(site_name, \'\')) AS site_name, MIN(NULLIF(dia_ban, \'\')) AS dia_ban, MIN(NULLIF(address, \'\')) AS address, MIN("long") AS lng, MIN(lat) AS lat FROM "' + bt + '" GROUP BY ma_csht', [])) {
              const k = String(r.ma_csht);
              if (!meta.has(k)) meta.set(k, { site_name: r.site_name || "", dia_ban: r.dia_ban || "", address: r.address || "", long: r.lng, lat: r.lat });
            }
          }
          const subs = [];
          let hasTraffic = false;
          for (const t of BTS_LL_TYPES) {
            const tt = monthTableName(t.prefix, m);
            if (await btsTableExists(env, tt)) {
              hasTraffic = true;
              subs.push('SELECT ma_csht, SUM("' + t.trafficCol + '") AS t, MIN("longtitude") AS lng, MIN("latitude") AS lat FROM "' + tt + '" GROUP BY ma_csht');
            }
          }
          monthInfo.push({ month: m, has_traffic: hasTraffic });
          if (!hasTraffic) { totalsByMonth[m] = null; continue; }
          const mm = new Map();
          for (const r of await btsPagedAll(env, 'SELECT ma_csht, SUM(t) AS total, MIN(lng) AS lng, MIN(lat) AS lat FROM (' + subs.join(" UNION ALL ") + ') GROUP BY ma_csht', [])) {
            mm.set(String(r.ma_csht), { total: r.total == null ? 0 : Number(r.total), lng: r.lng, lat: r.lat });
          }
          totalsByMonth[m] = mm;
        }
        for (const m of months) {
          const mm = totalsByMonth[m];
          if (!mm) continue;
          for (const k of mm.keys()) if (!meta.has(k)) meta.set(k, { site_name: "", dia_ban: "", address: "", long: mm.get(k).lng, lat: mm.get(k).lat });
        }
        const stations = [...meta.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([ma_csht, mt]) => {
          const totals = {};
          for (const m of months) {
            const mm = totalsByMonth[m];
            totals[m] = mm ? (mm.has(ma_csht) ? mm.get(ma_csht).total : 0) : null;
          }
          return { ma_csht, site_name: mt.site_name, dia_ban: mt.dia_ban, address: mt.address, long: mt.long, lat: mt.lat, totals };
        });
        return json({ ok: true, months: monthInfo, stations });
      }
      // ---- Tham so danh gia tram BTS luu luong thap (app_config) ----
      async function ensureAppConfig(env) {
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS app_config (key TEXT PRIMARY KEY, value TEXT)").run();
      }
      async function btsDefaultSettings(env) {
        const latest = await btsLatestMonth(env);
        return { threshold_gb: 100, mode: "1", months: latest ? [latest] : [] };
      }
      if (path === "/api/bts-settings" && method === "GET") {
        if (!hasModule(me, "channelmap")) return err("Tai khoan khong co quyen xem ban do kenh ban", 403);
        await ensureAppConfig(env);
        const row = await env.DB.prepare("SELECT value FROM app_config WHERE key = 'bts_low_traffic'").first();
        let settings = null;
        try { settings = row && row.value ? JSON.parse(row.value) : null; } catch (e) { settings = null; }
        if (!settings || typeof settings.threshold_gb !== "number" || !["1", "3", "6", "12"].includes(String(settings.mode)) || !Array.isArray(settings.months)) {
          settings = await btsDefaultSettings(env);
        } else {
          settings = { threshold_gb: settings.threshold_gb, mode: String(settings.mode), months: settings.months.filter((m) => /^\d{4}-(0[1-9]|1[0-2])$/.test(m)) };
        }
        return json({ ok: true, settings });
      }
      if (path === "/api/bts-settings" && method === "POST") {
        if (!isAdmin) return err("Chi admin moi duoc doi tham so luu luong tram BTS", 403);
        const b = await readBody(request);
        const threshold = Number(b.threshold_gb);
        const mode = String(b.mode || "");
        const months = Array.isArray(b.months) ? [...new Set(b.months.map((m) => String(m).trim()))].sort() : [];
        if (!Number.isFinite(threshold) || threshold <= 0 || threshold > 1000000) return err("Nguong luu luong thap phai la so > 0 GB/thang", 422);
        if (!["1", "3", "6", "12"].includes(mode)) return err("Kieu danh gia khong hop le", 422);
        if (months.length !== Number(mode) || months.some((m) => !/^\d{4}-(0[1-9]|1[0-2])$/.test(m))) return err("Danh sach thang danh gia phai du " + mode + " thang (YYYY-MM)", 422);
        await ensureAppConfig(env);
        const settings = { threshold_gb: threshold, mode, months };
        await env.DB.prepare("INSERT INTO app_config (key, value) VALUES ('bts_low_traffic', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(JSON.stringify(settings)).run();
        return json({ ok: true, settings });
      }
      // theo NV". Nguon: bang CSKBH_MMYYYY (5.11/5.10) + tai khoan diem ban +
      // bang kenh_ban thang do (ma NV quan ly) + bang cbcnv (ten NV).
      // Join dong CS (26/11/2026, anh Tuan): ma_diem_ban (CSKBH) map voi
      // ma_kenh (bang kenh_ban) TRUOC, roi ma tai khoan, cuoi cung la SDT.
      // Mau so: hop nhat tai khoan diem ban + danh sach kenh ban thang + diem
      // chi co trong file cham soc (de diem da CS luon nam trong mau so).
      // NVQL (26/11/2026, anh Tuan): nguon DUY NHAT la bang CSKBH; moi dong
      // deu tinh (khong loc trang thai/anh/toa do); mau so chi tu bang kenh_ban
      // cua thang + diem chi co trong file CS. DUQ >= 2 ngay khac nhau/thang,
      // DBL >= 1 ngay/thang; ky nam thi dat neu dat chuan o it nhat 1 thang.
      // Tinh toan cham soc NVKD tu du lieu import CSKBH (dung chung cho
      // /api/care-nvql va /api/care/reports/nvkd): vu tru diem ban tu bang
      // kenh_ban thang gan nhat trong ky + diem chi co trong file CS; moi
      // dong CS deu tinh, dem theo ngay khac nhau; DUQ >= 2 ngay/thang,
      // DBL >= 1 ngay/thang. Tra ve posMap (moi diem co ten + days {thang:Set})
      // cung by_unit/by_nv/tong/diag.
      const buildCareNvkd = async (env, curMonths, scopeUnitIds) => {
        const inScope = (duid) => scopeUnitIds === null || (duid != null && scopeUnitIds.includes(duid));
        const normU = (s) => String(s == null ? "" : s).trim().toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d").replace(/[–—−‐‒]/g, "-").replace(/\s+/g, " ").replace(/\s*-\s*/g, "-");
        const allUnits = (await env.DB.prepare("SELECT id, ten_don_vi FROM don_vi").all()).results || [];
        const unitNameToId = {};
        const duidToName = {};
        for (const u of allUnits) { unitNameToId[normU(u.ten_don_vi)] = u.id; duidToName[u.id] = u.ten_don_vi; }
        const normE2 = (s) => String(s == null ? "" : s).trim().toUpperCase().replace(/\s+/g, "");
        const resolveType = (hang, loai) => {
          const h = normLoaiKenh(hang);
          if (h === "DUQ" || h === "DBL") return h;
          return normLoaiKenh(loai);
        };
        // Vu tru diem ban: bang kenh_ban thang gan nhat trong ky + diem chi co
        // trong file CS (26/11/2026, anh Tuan: tong kenh la 480 dong kenh_ban;
        // tai khoan diem ban KHONG cong vao mau so vi ma kenh tai khoan dang
        // KBH... khac ma kenh_ban QNH... nen cong trung thanh 655 diem).
        const posMap = new Map();
        const eloadToKey = new Map();
        const codeAlias = new Map();
        const kbCodeToKey = new Map(); // ma_kenh trong bang kenh_ban -> key
        const registerKeys = (key, code, el) => {
          if (code) codeAlias.set("mk:" + code, key);
          if (el) eloadToKey.set(el, key);
        };
        const resolveKey = (code, el) => {
          if (code && codeAlias.has("mk:" + code)) return codeAlias.get("mk:" + code);
          if (el && eloadToKey.has(el)) return eloadToKey.get(el);
          if (code && posMap.has("mk:" + code)) return "mk:" + code;
          return null;
        };
        const newPos = (key, p) => {
          const o = { code: "", eload: "", ten: "", don_vi_id: null, ten_don_vi: "", type: "", mgr: "", mgrTen: "", days: {}, ...p };
          posMap.set(key, o);
          registerKeys(key, o.code, o.eload);
          return o;
        };
        // (1) Bang kenh_ban thang gan nhat trong ky: vu tru mau so + ma NV
        // quan ly + ten NV (ten_nv_bh).
        for (const mk of [...curMonths].reverse()) {
          const t = await monthTableExists(env, KENH_BAN_PREFIX, mk);
          if (!t) continue;
          const kbRows = (await env.DB.prepare('SELECT * FROM "' + t + '"').all()).results || [];
          for (const r of kbRows) {
            const code = normE2(r.ma_kenh);
            const el = normE2(r.so_eload);
            let key = resolveKey(code, el);
            const duid = r.don_vi_id != null && String(r.don_vi_id).trim() !== "" ? Number(r.don_vi_id) : (unitNameToId[normU(r.don_vi)] || null);
            const tp = resolveType(r.hang_kenh, r.loai_kenh);
            if (!key) {
              key = code ? "mk:" + code : (el ? "el:" + el : null);
              if (!key) continue;
              newPos(key, { code, eload: el, ten: r.ten_diem_ban ? String(r.ten_diem_ban).trim() : "", don_vi_id: duid, ten_don_vi: duid != null ? (duidToName[duid] || "") : (r.don_vi || ""), type: tp, mgr: normE2(r.ma_nv_quan_ly), mgrTen: r.ten_nv_bh ? String(r.ten_nv_bh).trim() : "" });
              if (code) kbCodeToKey.set(code, key);
            } else {
              const p = posMap.get(key);
              registerKeys(key, code, el);
              if (code) kbCodeToKey.set(code, key);
              if (!p.type && tp) p.type = tp;
              if (!p.ten && r.ten_diem_ban) p.ten = String(r.ten_diem_ban).trim();
              if (p.don_vi_id == null && duid != null) { p.don_vi_id = duid; p.ten_don_vi = duidToName[duid] || r.don_vi || p.ten_don_vi; }
              if (!p.mgr && normE2(r.ma_nv_quan_ly)) p.mgr = normE2(r.ma_nv_quan_ly);
              if (!p.mgrTen && r.ten_nv_bh) p.mgrTen = String(r.ten_nv_bh).trim();
            }
          }
          break;
        }
        // (3) Ten NV quan ly tu bang cbcnv thang gan nhat trong ky
        const mgrName = new Map();
        for (const mk of [...curMonths].reverse()) {
          const t = await monthTableExists(env, CBCNV_PREFIX, mk);
          if (!t) continue;
          const mrs = (await env.DB.prepare('SELECT * FROM "' + t + '"').all()).results || [];
          for (const m of mrs) {
            const nm = String(m.ho_ten || "").trim();
            if (!nm) continue;
            for (const col of ["ma_smcs", "ma_hrm", "user_ccbs"]) {
              const k = normE2(m[col]);
              if (k && !mgrName.has(k)) mgrName.set(k, nm);
            }
          }
          break;
        }
        // (4) Dong cham soc: MOI dong deu tinh (26/11/2026, anh Tuan: du lieu
        // import 100% hop le), dem theo ngay khac nhau; chi bo dong khong doc
        // duoc ngay (khong xep vao thang nao duoc).
        let tables = [];
        let careRows = 0, validRows = 0;
        const diag = { matched_kb: 0, matched_phone: 0, matched_code: 0, matched_new: 0, rows_no_key: 0, date_bad: 0, status_top: {} };
        for (const mk of curMonths) {
          const t = await monthTableExists(env, CSKBH_PREFIX, mk);
          if (!t) continue;
          tables.push(t);
          const rows = (await env.DB.prepare('SELECT * FROM "' + t + '"').all()).results || [];
          for (const r of rows) {
            careRows++;
            const code = normE2(r.ma_diem_ban);
            const el = normE2(r.sdt_diem_ban);
            const nvCode = normE2(r.ma_hrm_nv);
            if (!code && !el) { diag.rows_no_key++; continue; }
            // Join chinh: ma_diem_ban (CSKBH) <-> ma_kenh (bang kenh_ban),
            // roi ma tai khoan, cuoi cung SDT (26/11/2026, anh Tuan).
            let key = null, matchHow = "";
            if (code && kbCodeToKey.has(code)) { key = kbCodeToKey.get(code); matchHow = "kb"; }
            else if (el && eloadToKey.has(el)) { key = eloadToKey.get(el); matchHow = "phone"; }
            else if (code && posMap.has("mk:" + code)) { key = "mk:" + code; matchHow = "code"; }
            let p = key ? posMap.get(key) : null;
            if (p) { if (matchHow === "kb") diag.matched_kb++; else if (matchHow === "phone") diag.matched_phone++; else diag.matched_code++; }
            else diag.matched_new++;
            if (!p) {
              key = code ? "mk:" + code : "el:" + el;
              const duid = unitNameToId[normU(r.phong_bhkv)] || null;
              p = newPos(key, { code, eload: el, ten: r.ten_diem_ban ? String(r.ten_diem_ban).trim() : "", don_vi_id: duid, ten_don_vi: duid != null ? (duidToName[duid] || "") : (r.phong_bhkv || ""), type: normLoaiKenh(r.loai_diem_ban), mgr: nvCode, mgrTen: r.nhan_vien_quan_ly ? String(r.nhan_vien_quan_ly).trim() : "" });
            } else {
              registerKeys(key, code, el);
            }
            if (!p.mgr && nvCode) { p.mgr = nvCode; p.mgrTen = r.nhan_vien_quan_ly ? String(r.nhan_vien_quan_ly).trim() : p.mgrTen; }
            if (!p.type) p.type = normLoaiKenh(r.loai_diem_ban);
            if (!p.ten && r.ten_diem_ban) p.ten = String(r.ten_diem_ban).trim();
            if (p.don_vi_id == null) {
              const duid = unitNameToId[normU(r.phong_bhkv)] || null;
              if (duid != null) { p.don_vi_id = duid; p.ten_don_vi = duidToName[duid] || p.ten_don_vi; }
            }
            const stN = normCareStatus(r.trang_thai_cham_soc);
            const stK = stN || "(trong)";
            diag.status_top[stK] = (diag.status_top[stK] || 0) + 1;
            const day = normCareDate(r.ngay_cham_soc);
            if (!day) { diag.date_bad++; continue; }
            validRows++;
            const mm = day.slice(0, 7);
            if (!p.days[mm]) p.days[mm] = new Set();
            p.days[mm].add(day);
          }
        }
        // Dat chuan trong ky: DUQ >= 2 ngay khac nhau o it nhat 1 thang; DBL >= 1 ngay
        const isCared = (p) => {
          if (p.type === "DUQ") return curMonths.some((mk) => (p.days[mk] ? p.days[mk].size : 0) >= 2);
          if (p.type === "DBL") return curMonths.some((mk) => (p.days[mk] ? p.days[mk].size : 0) >= 1);
          return false;
        };
        const rate1 = (a, b) => b > 0 ? Math.round(a / b * 1000) / 10 : null;
        const byUnitMap = new Map();
        const byNvMap = new Map();
        let posNoMgr = 0, posUnclassified = 0;
        for (const p of posMap.values()) {
          if (!inScope(p.don_vi_id)) continue;
          if (p.type !== "DUQ" && p.type !== "DBL") { posUnclassified++; continue; }
          const cared = isCared(p);
          const ukey = p.don_vi_id != null ? "id:" + p.don_vi_id : "ten:" + normU(p.ten_don_vi || "Chưa xác định");
          const u = byUnitMap.get(ukey) || { don_vi_id: p.don_vi_id, ten: p.don_vi_id != null ? (duidToName[p.don_vi_id] || p.ten_don_vi || "Đơn vị " + p.don_vi_id) : (p.ten_don_vi || "Chưa xác định"), sl_duq: 0, sl_duq_cs: 0, sl_dbl: 0, sl_dbl_cs: 0 };
          if (p.type === "DUQ") { u.sl_duq++; if (cared) u.sl_duq_cs++; } else { u.sl_dbl++; if (cared) u.sl_dbl_cs++; }
          byUnitMap.set(ukey, u);
          if (!p.mgr) { posNoMgr++; continue; }
          const nv = byNvMap.get(p.mgr) || { ma_nv: p.mgr, ten_nv: mgrName.get(p.mgr) || p.mgrTen || p.mgr, don_vi_id: p.don_vi_id, ten_don_vi: u.ten, sl_duq: 0, sl_duq_cs: 0, sl_dbl: 0, sl_dbl_cs: 0, _units: {} };
          if (p.type === "DUQ") { nv.sl_duq++; if (cared) nv.sl_duq_cs++; } else { nv.sl_dbl++; if (cared) nv.sl_dbl_cs++; }
          const uk2 = p.don_vi_id != null ? p.don_vi_id : "x";
          nv._units[uk2] = (nv._units[uk2] || 0) + 1;
          byNvMap.set(p.mgr, nv);
        }
        // Don vi cua NV = don vi co nhieu diem quan ly nhat (trong pham vi)
        for (const nv of byNvMap.values()) {
          let best = null, bestN = -1;
          for (const k in nv._units) { if (nv._units[k] > bestN) { bestN = nv._units[k]; best = k; } }
          if (best !== null && best !== "x") { nv.don_vi_id = Number(best); nv.ten_don_vi = duidToName[nv.don_vi_id] || nv.ten_don_vi; }
          delete nv._units;
        }
        const by_unit = [...byUnitMap.values()].map((u) => ({ ...u, ty_le_duq: rate1(u.sl_duq_cs, u.sl_duq), ty_le_dbl: rate1(u.sl_dbl_cs, u.sl_dbl) }));
        // Chi liet ke NV duoc giao quan ly it nhat 1 diem DUQ/DBL (26/11/2026,
        // anh Tuan: NV khong co diem ban thi an di). NV chi co diem DDV hoac
        // chua phan loai da bi loai o vong lap tren, day la lop chan them.
        const by_nv = [...byNvMap.values()].filter((nv) => (nv.sl_duq || 0) + (nv.sl_dbl || 0) > 0).map((nv) => ({ ...nv, ty_le_duq: rate1(nv.sl_duq_cs, nv.sl_duq), ty_le_dbl: rate1(nv.sl_dbl_cs, nv.sl_dbl) })).sort((a, b) => String(a.ten_don_vi).localeCompare(String(b.ten_don_vi), "vi") || String(a.ten_nv).localeCompare(String(b.ten_nv), "vi"));
        const tong = by_unit.reduce((t, u) => ({ sl_duq: t.sl_duq + u.sl_duq, sl_duq_cs: t.sl_duq_cs + u.sl_duq_cs, sl_dbl: t.sl_dbl + u.sl_dbl, sl_dbl_cs: t.sl_dbl_cs + u.sl_dbl_cs }), { sl_duq: 0, sl_duq_cs: 0, sl_dbl: 0, sl_dbl_cs: 0 });
        tong.ty_le_duq = rate1(tong.sl_duq_cs, tong.sl_duq);
        tong.ty_le_dbl = rate1(tong.sl_dbl_cs, tong.sl_dbl);
        return { posMap, by_unit, by_nv, tong, tables, careRows, validRows, meta: { pos_no_mgr: posNoMgr, pos_unclassified: posUnclassified }, diag };
      };
      if (path === "/api/care-nvql" && method === "GET") {
        if (!hasModule(me, "salesdash")) return err("Tai khoan khong co quyen xem Dashboard ban hang", 403);
        const ky = url.searchParams.get("ky") === "nam" ? "nam" : "thang";
        const nowS = saigonNow();
        let thang = String(url.searchParams.get("thang") || "").trim();
        if (!/^\d{4}-\d{2}$/.test(thang)) thang = nowS.slice(0, 7);
        let nam = parseInt(url.searchParams.get("nam"), 10);
        if (!nam || nam < 2000 || nam > 2100) nam = Number(nowS.slice(0, 4));
        const curMonths = ky === "nam"
          ? Array.from({ length: 12 }, (_, i) => nam + "-" + String(i + 1).padStart(2, "0"))
          : [thang];
        const periodLabel = ky === "nam" ? "năm " + nam : "tháng " + Number(thang.slice(5, 7)) + "/" + thang.slice(0, 4);
        let scopeUnitIds = null;
        const leaderScoped = isLeaderLike && me.don_vi_id;
        if (leaderScoped) {
          const urs = (await env.DB.prepare(unitSubtreeCTE() + " SELECT d.id, d.ten_don_vi FROM don_vi d WHERE d.id IN (SELECT id FROM subtree)").bind(me.don_vi_id).all()).results || [];
          scopeUnitIds = urs.map((u) => u.id);
        } else if (!isPrivileged) {
          scopeUnitIds = me.don_vi_id ? [me.don_vi_id] : [];
        }
        const r = await buildCareNvkd(env, curMonths, scopeUnitIds);
        const statusTop = Object.entries(r.diag.status_top).sort((a, b) => b[1] - a[1]).slice(0, 6);
        return json({ ok: true, ky, thang: ky === "thang" ? curMonths[0] : null, nam: ky === "nam" ? nam : null, period_label: periodLabel, has_data: r.tables.length > 0, tables: r.tables, care_rows: r.careRows, valid_rows: r.validRows, by_unit: r.by_unit, by_nv: r.by_nv, tong: r.tong, meta: r.meta, diag: { tables: r.tables, care_rows: r.careRows, valid_rows: r.validRows, matched_kb_code: r.diag.matched_kb, matched_phone: r.diag.matched_phone, matched_code_other: r.diag.matched_code, matched_new: r.diag.matched_new, rows_no_key: r.diag.rows_no_key, date_bad: r.diag.date_bad, status_top: statusTop } });
      }

      // ---- Dong bo du lieu tu Google Sheet (module 5.10) ----
      // 11 mon: SMCS + TNTTTB (cot lay tu loai_du_lieu, muc 5.6) + 9 loai
      // TTCSKH (cot co dinh nhu module 5.9). Chi dong bo vao bang cua THANG
      // HIEN TAI, che do thay the toan bo; bang chua co thi tu tao moi.
      const GSHEET_ITEMS = [
        { key: "SMCS", name: "Dữ liệu đầu vào bảng SMCS", kind: "datatype" },
        { key: "TNTTTB", name: "Dữ liệu đầu vào bảng TNTTTB", kind: "datatype" },
        { key: "OBCKN", name: "Dữ liệu đầu vào bảng chi tiết OBCKN", kind: "ttcskh" },
        { key: "OBCKD", name: "Dữ liệu đầu vào bảng chi tiết OBCKD", kind: "ttcskh" },
        { key: "OBBG", name: "Dữ liệu đầu vào bảng chi tiết OBBG", kind: "ttcskh" },
        { key: "OBHVC", name: "Dữ liệu đầu vào bảng chi tiết OBHVC", kind: "ttcskh" },
        { key: "THCKN", name: "Dữ liệu đầu vào bảng THCKN", kind: "ttcskh" },
        { key: "THCKD", name: "Dữ liệu đầu vào bảng THCKD", kind: "ttcskh" },
        { key: "THBG", name: "Dữ liệu đầu vào bảng THBG", kind: "ttcskh" },
        { key: "THHVC", name: "Dữ liệu đầu vào bảng THHVC", kind: "ttcskh" },
        { key: "IPCC", name: "Dữ liệu đầu vào bảng IPCC", kind: "ttcskh" },
        { key: "CSKBH", name: "Kết quả chăm sóc kênh bán hàng", kind: "cskbh" },
      ];
      // Cot dich + ten bang thang hien tai cua 1 mon. Tra {error} neu loai
      // SMCS/TNTTTB chua duoc cau hinh o muc 5.6.
      const gsheetTarget = async (env, key, monthArg) => {
        const item = GSHEET_ITEMS.find((x) => x.key === key);
        if (!item) return { error: "Mon dong bo khong ton tai: " + key };
        const month = (monthArg === undefined || monthArg === null || String(monthArg) === "") ? saigonNow().slice(0, 7) : String(monthArg);
        if (item.kind === "ttcskh") {
          const t = TTCSKH_TYPES.find((x) => x.code === key);
          return { item, month, prefix: t.prefix, name: t.name, table: monthTableName(t.prefix, month), columns: t.columns.map(([k, ty, lb]) => ({ key: k, type: ty, label: lb })) };
        }
        if (item.kind === "cskbh") {
          return { item, month, prefix: CSKBH_PREFIX, name: "Kết quả chăm sóc kênh bán hàng", table: monthTableName(CSKBH_PREFIX, month), columns: CSKBH_COLUMNS.map(([k, ty, lb]) => ({ key: k, type: ty, label: lb })) };
        }
        const types = await getDataTypes(env);
        const dt = types.find((t) => t.code === key);
        if (!dt) return { item, month, error: "Chua cau hinh loai du lieu " + key + " o muc 5.6 (Quan ly loai du lieu). Hay tao loai du lieu nay truoc roi quay lai day." };
        return { item, month, prefix: dt.prefix, name: dt.name, table: monthTableName(dt.prefix, month), columns: (dt.columns || []).map((c) => ({ key: c.key, type: c.type === "money" || c.type === "number" ? "REAL" : "TEXT", label: c.label })) };
      };
      // Doc cau hinh da luu cua 1 mon (null neu chua cau hinh).
      const gsheetReadConfig = async (env, key) => {
        await ensureGsheetConfig(env);
        const r = await env.DB.prepare("SELECT * FROM gsheet_sync_config WHERE data_key = ?").bind(key).first();
        if (!r) return null;
        let colMap = null;
        try { colMap = r.col_map ? JSON.parse(r.col_map) : null; } catch (e) { colMap = null; }
        return { key: r.data_key, sheet_url: r.sheet_url || "", gid: r.gid || "0", start_col: r.start_col || "", start_row: r.start_row, end_col: r.end_col || "", end_row: r.end_row, col_map: colMap, updated_at: r.updated_at, last_sync_at: r.last_sync_at, last_sync_rows: r.last_sync_rows, last_sync_status: r.last_sync_status, last_sync_msg: r.last_sync_msg };
      };
      const gsheetWriteSyncStatus = async (env, key, status, rows, msg) => {
        await env.DB.prepare("UPDATE gsheet_sync_config SET last_sync_at = ?, last_sync_rows = ?, last_sync_status = ?, last_sync_msg = ? WHERE data_key = ?").bind(saigonNow(), rows, status, msg || "", key).run();
      };
      const gsheetErr = (message, status) => Object.assign(new Error(message), { status });
      // Thang dong bo YYYY-MM; trong -> thang Saigon hien tai; sai dinh dang -> { ok:false }.
      const gsheetReqMonth = (v) => {
        const m = String(v || "").trim();
        if (!m) return { ok: true, month: saigonNow().slice(0, 7) };
        if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(m)) return { ok: false, error: "Thang dong bo khong hop le (YYYY-MM): " + m };
        return { ok: true, month: m };
      };
      // Dong bo 1 mon: tai sheet -> ap vung/map -> thay the bang thang hien tai.
      const gsheetSyncOne = async (env, meUser, key, monthArg) => {
        const target = await gsheetTarget(env, key, monthArg);
        if (target.error) throw gsheetErr(target.error, 422);
        const cfg = await gsheetReadConfig(env, key);
        if (!cfg || !cfg.sheet_url) throw gsheetErr("Mon " + key + " chua cau hinh link Google Sheet. Hay nhap link, xem truoc va luu cau hinh truoc.", 422);
        // Bang thang dong bo bi khoa -> canh bao + KHONG cho dong bo (ca admin),
        // kiem tra som truoc khi tai sheet.
        const locked = await isTableLocked(env, target.table);
        if (locked) throw gsheetErr("Bang " + target.table + " da bi khoa (thang " + target.month + "). Khong the dong bo vao bang da khoa.", 403);
        let grid;
        try { grid = await fetchSheetGrid(cfg.sheet_url, cfg.gid); }
        catch (e) { throw gsheetErr(e.message, 422); }
        let ranged;
        try { ranged = applyGsheetRange(grid, cfg); }
        catch (e) { throw gsheetErr(e.message, 422); }
        const columns = target.columns.map((c) => [c.key, c.type]);
        const colNames = columns.map(([n]) => n);
        let map = (cfg.col_map && typeof cfg.col_map === "object" && Object.keys(cfg.col_map).length)
          ? { ...cfg.col_map }
          : suggestGsheetMap(ranged.headers, target.columns.map((c) => [c.key, c.type, c.label]));
        // Rieng TNTTTB: map da luu tu mau cot cu (15 cot, vi tri cot
        // theo mau cu) lech vi tri so voi sheet mau moi 47 cot va chua
        // co 2 cot tien. Khi map da luu CHUA bao gom tien_hoa_mang +
        // tien_goi thi tieu de sheet khop dung ten cot DB/nhan cot
        // thang (goi y theo tieu de), map da luu chi lap vi tri/cot DB
        // ma tieu de khong khop duoc — tranh map cu chi sai cot
        // (sdt_kenh_ban tro vao cot SDT mua) lam dong khong gan duoc
        // diem ban. Map da luu da du 2 cot tien (admin map tay theo
        // mau moi) va cac mon khac: giu nguyen map da luu nhu truoc.
        if (key === "TNTTTB" && cfg.col_map && typeof cfg.col_map === "object" && Object.keys(cfg.col_map).length) {
          const savedCovered = new Set(Object.values(map));
          if (!savedCovered.has("tien_hoa_mang") || !savedCovered.has("tien_goi")) {
            const suggested = suggestGsheetMap(ranged.headers, target.columns.map((c) => [c.key, c.type, c.label]));
            const merged = { ...suggested };
            const coveredDb = new Set(Object.values(merged));
            for (const idx in map) {
              if (merged[idx] === undefined && !coveredDb.has(map[idx])) {
                merged[idx] = map[idx];
                coveredDb.add(map[idx]);
              }
            }
            map = merged;
          }
        }
        // TNTTTB mau 47 cot: thieu map 2 cot tien thi doanh thu sau dong
        // bo se ve 0 (bang moi co cot tien nhung rong) — chan dong bo va
        // bao ro de admin mo rong vung/map o muc 5.10 truoc, thay vi ghi
        // de bang thang bang du lieu thieu cot tien.
        if (key === "TNTTTB") {
          const covered = new Set(Object.values(map));
          if (!covered.has("tien_hoa_mang") || !covered.has("tien_goi")) {
            throw gsheetErr("Mon TNTTTB chua map du 2 cot 'Tien hoa mang' va 'Tien goi' (mau 47 cot tu 22/12/2026). Hay vao muc 5.10 mo rong vung du lieu den cot cuoi cua file goc va map lai 2 cot nay roi dong bo lai; chua dong bo de tranh doanh thu TNTTTB ve 0.", 422);
          }
        }
        // Chuyen dong sheet -> dong DB theo map (cot khong map thi bo qua,
        // cot DB khong map thi de trong); dong rong hoan toan thi bo.
        const dbRows = [];
        for (const r of ranged.rows) {
          const obj = {};
          let any = false;
          for (const idx in map) {
            const dbCol = map[idx];
            if (!colNames.includes(dbCol)) continue;
            const v = r[Number(idx)];
            if (v !== undefined && v !== null && String(v).trim() !== "") { obj[dbCol] = v; any = true; }
          }
          if (any) dbRows.push(obj);
        }
        if (!dbRows.length) throw gsheetErr("Sheet khong co dong du lieu nao sau khi ap vung va map cot (tieu de: " + ranged.headers.filter((h) => String(h).trim() !== "").join(", ") + ").", 422);
        await env.DB.prepare('DROP TABLE IF EXISTS "' + target.table + '"').run();
        await env.DB.prepare(createTableSQL(target.table, columns)).run();
        await ensureListColumns(env, target.table, columns);
        const numericCols = new Set(columns.filter(([, t]) => t === "REAL").map(([n]) => n));
        const toNum = target.item.kind === "ttcskh" ? toNumberTtcskh : toNumber;
        const sql =
          'INSERT INTO "' + target.table + '" (' + colNames.map((n) => '"' + n + '"').join(", ") +
          ", imported_by) VALUES (" + colNames.map(() => "?").join(", ") + ", ?)";
        let inserted = 0;
        const CHUNK = 100;
        for (let i = 0; i < dbRows.length; i += CHUNK) {
          const batch = dbRows.slice(i, i + CHUNK).map((row) => {
            const vals = colNames.map((n) => {
              const v = row[n];
              return numericCols.has(n) ? toNum(v) : toText(v);
            });
            vals.push(meUser.username);
            return env.DB.prepare(sql).bind(...vals);
          });
          await env.DB.batch(batch);
          inserted += batch.length;
        }
        await gsheetWriteSyncStatus(env, key, "ok", inserted, "Dong bo thanh cong " + inserted + " dong vao " + target.table);
        return { key, table: target.table, inserted };
      };
      if (path === "/api/gsheet/config" && method === "GET") {
        if (!isAdminLike) return err("Chi admin/subadmin moi duoc su dung module Dong bo Google Sheet", 403);
        await ensureGsheetConfig(env);
        const mr = gsheetReqMonth(url.searchParams.get("thang"));
        if (!mr.ok) return err(mr.error, 422);
        const month = mr.month;
        const items = [];
        for (const it of GSHEET_ITEMS) {
          const target = await gsheetTarget(env, it.key, month);
          const cfg = await gsheetReadConfig(env, it.key);
          let table = null, exists = false, rows = 0, locked = false;
          if (!target.error) {
            table = target.table;
            const ex = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name = ?").bind(table).first();
            exists = !!ex;
            if (exists) {
              const c = await env.DB.prepare('SELECT COUNT(*) AS n FROM "' + table + '"').first();
              rows = c ? c.n : 0;
            }
            locked = await isTableLocked(env, table);
          }
          items.push({ key: it.key, name: it.name, kind: it.kind, error: target.error || null, columns: target.error ? [] : target.columns, table, exists, rows, locked, config: cfg });
        }
        return json({ ok: true, month, items });
      }
      if (path === "/api/gsheet/config" && method === "POST") {
        if (!isAdminLike) return err("Chi admin/subadmin moi duoc su dung module Dong bo Google Sheet", 403);
        const b = await readBody(request);
        const key = String(b.key || "").toUpperCase();
        if (!GSHEET_ITEMS.some((x) => x.key === key)) return err("Mon dong bo khong ton tai: " + (b.key || ""), 422);
        const sheetUrl = toText(b.sheet_url);
        if (!sheetUrl) return err("Chua nhap link Google Sheet", 422);
        let parsed;
        try { parsed = parseSheetLink(sheetUrl); } catch (e) { return err(e.message, 422); }
        try { parseGsheetRange(b); } catch (e) { return err(e.message, 422); }
        const gid = toText(b.gid) || parsed.gid;
        const target = await gsheetTarget(env, key);
        let colMap = null;
        if (b.col_map && typeof b.col_map === "object") {
          const known = target.error ? null : new Set(target.columns.map((c) => c.key));
          colMap = {};
          for (const idx in b.col_map) {
            const v = String(b.col_map[idx] || "");
            if (!/^\d+$/.test(String(idx)) || !v) continue;
            if (known && !known.has(v)) continue;
            colMap[idx] = v;
          }
        }
        await ensureGsheetConfig(env);
        await env.DB.prepare(
          "INSERT INTO gsheet_sync_config (data_key, sheet_url, gid, start_col, start_row, end_col, end_row, col_map, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(data_key) DO UPDATE SET sheet_url = excluded.sheet_url, gid = excluded.gid, start_col = excluded.start_col, start_row = excluded.start_row, end_col = excluded.end_col, end_row = excluded.end_row, col_map = COALESCE(excluded.col_map, gsheet_sync_config.col_map), updated_at = excluded.updated_at"
        )
          .bind(key, sheetUrl, gid, toText(b.start_col) || null, b.start_row === "" || b.start_row == null ? null : Number(b.start_row), toText(b.end_col) || null, b.end_row === "" || b.end_row == null ? null : Number(b.end_row), colMap ? JSON.stringify(colMap) : null, saigonNow())
          .run();
        return json({ ok: true, key });
      }
      if (path === "/api/gsheet/preview" && method === "POST") {
        if (!isAdminLike) return err("Chi admin/subadmin moi duoc su dung module Dong bo Google Sheet", 403);
        const b = await readBody(request);
        const key = String(b.key || "").toUpperCase();
        const target = await gsheetTarget(env, key);
        if (target.error) return err(target.error, 422);
        const sheetUrl = toText(b.sheet_url);
        if (!sheetUrl) return err("Chua nhap link Google Sheet", 422);
        try {
          const grid = await fetchSheetGrid(sheetUrl, toText(b.gid));
          const ranged = applyGsheetRange(grid, b);
          return json({ ok: true, key, headers: ranged.headers, sample: ranged.rows.slice(0, 10), total_rows: ranged.totalRows, total_cols: ranged.totalCols, suggested_map: suggestGsheetMap(ranged.headers, target.columns.map((c) => [c.key, c.type, c.label])), columns: target.columns });
        } catch (e) { return err(e.message, 422); }
      }
      if (path === "/api/gsheet/sync" && method === "POST") {
        if (!isAdminLike) return err("Chi admin/subadmin moi duoc su dung module Dong bo Google Sheet", 403);
        const b = await readBody(request);
        const key = String(b.key || "").toUpperCase();
        const mr = gsheetReqMonth(b.thang);
        if (!mr.ok) return err(mr.error, 422);
        try {
          const r = await gsheetSyncOne(env, me, key, mr.month);
          return json({ ok: true, ...r });
        } catch (e) {
          try { await gsheetWriteSyncStatus(env, key, "error", null, e.message); } catch (e2) { /* bo qua */ }
          return err(e.message, e.status || 500);
        }
      }
      if (path === "/api/gsheet/sync-all" && method === "POST") {
        if (!isAdminLike) return err("Chi admin/subadmin moi duoc su dung module Dong bo Google Sheet", 403);
        const b = await readBody(request);
        const mr = gsheetReqMonth(b.thang);
        if (!mr.ok) return err(mr.error, 422);
        const results = [];
        for (const it of GSHEET_ITEMS) {
          const cfg = await gsheetReadConfig(env, it.key);
          if (!cfg || !cfg.sheet_url) { results.push({ key: it.key, ok: false, skipped: true, error: "Chua cau hinh" }); continue; }
          try {
            const r = await gsheetSyncOne(env, me, it.key, mr.month);
            results.push({ key: it.key, ok: true, table: r.table, inserted: r.inserted });
          } catch (e) {
            try { await gsheetWriteSyncStatus(env, it.key, "error", null, e.message); } catch (e2) { /* bo qua */ }
            results.push({ key: it.key, ok: false, error: e.message });
          }
        }
        return json({ ok: true, results });
      }

// ---- Dinh nghia loai kenh ban (module 5.7 "Cau hinh loai kenh ban") ----
// Admin dinh nghia: Loai diem ban (nhu trong file danh sach kenh) -> Hang kenh
// (VD: ĐUQ, ĐBL, Chuoi, ĐGD, GARA, ĐDV). He thong tra bang nay khi import
// danh sach kenh ban de xac dinh hang kenh cua tung diem ban.
async function ensureLoaikenh(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS loai_kenh_ban (id INTEGER PRIMARY KEY AUTOINCREMENT, loai_diem_ban TEXT NOT NULL UNIQUE, hang_kenh TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT)"
  ).run();
}
// Chuan hoa khoa tra cuu (khong dau, khong phan biet hoa/thuong) — dung chung
// cho bang dinh nghia va gia tri "Loai diem ban" trong file kenh.
function normKbKey(s) {
  return String(s == null ? "" : s).trim().toLowerCase()
    .normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d")
    .replace(/[–—−‐‒]/g, "-").replace(/\s+/g, " ").replace(/\s*-\s*/g, "-");
}

// ---- Import danh sach kenh ban / CBCNV theo thang ----
      // Moi thang 1 bang: kenh_ban_MMYYYY / cbcnv_MMYYYY. Client tu map cot
      // Excel ve truong chuan va loai bo cot khong lien quan truoc khi gui;
      // server chi nhan cac truong chuan, tu giai don_vi -> don_vi_id.
      if ((path === "/api/kenh-ban/import" || path === "/api/cbcnv/import") && method === "POST") {
        if (!isAdminLike && !me.can_import && !hasModuleExplicit(me, "import")) return err("Tai khoan khong co quyen import du lieu", 403);
        if (!hasModule(me, "import")) return err("Tai khoan khong co quyen su dung module Quan ly du lieu dau vao", 403);
        const isKenh = path === "/api/kenh-ban/import";
        const prefix = isKenh ? KENH_BAN_PREFIX : CBCNV_PREFIX;
        const label = isKenh ? "danh sach kenh ban" : "danh sach CBCNV";
        const b = await readBody(request);
        const mode = b.mode === "replace" ? "replace" : b.mode === "create" ? "create" : "append";
        const thang = Number(b.thang);
        const nam = Number(b.nam);
        if (!thang || thang < 1 || thang > 12 || !nam) return err("Thang/nam import khong hop le", 422);
        const table = prefix + "_" + String(thang).padStart(2, "0") + nam;
        const columns = isKenh ? KENH_BAN_COLS : CBCNV_COLS;
        const colNames = columns.map(([n]) => n);
        const rawRows = Array.isArray(b.rows) ? b.rows : [];
        let rows = rawRows.filter((row) => {
          if (!row || typeof row !== "object") return false;
          return colNames.some((n) => {
            const v = row[n];
            return v !== null && v !== undefined && String(v).trim() !== "";
          });
        });
        // Kenh ban: chi import dong co "ID diem ban HRM" (id_hrm) — dong
        // thieu ID nay bi bo qua hoan toan, khong ghi vao CSDL.
        let skippedEmptyId = 0;
        if (isKenh) {
          const kept = [];
          for (const row of rows) {
            const idv = row.id_hrm;
            if (idv === undefined || idv === null || String(idv).trim() === "") { skippedEmptyId++; continue; }
            kept.push(row);
          }
          rows = kept;
        }
        if (!rows.length) return err(skippedEmptyId > 0 ? "Tat ca " + skippedEmptyId + " dong deu thieu ID diem ban HRM nen khong co dong nao de import" : "Khong co dong du lieu nao de import", 422);
        if (mode === "replace" && !isAdmin) {
          const locked = await isTableLocked(env, table);
          if (locked) return err("Bang " + table + " dang bi khoa thay the. Chi admin moi duoc thay the. Lien he admin de mo khoa neu can.", 403);
        }
        if (mode === "create") {
          const ex = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name = ?").bind(table).first();
          if (ex) return err("Bang " + label + " thang " + thang + "/" + nam + " da ton tai. Hay dung che do 'Cap nhat' de nap them, hoac 'Thay the' de nap lai tu dau.", 409);
        }
        if (mode === "replace") {
          await env.DB.prepare('DROP TABLE IF EXISTS "' + table + '"').run();
        }
        await env.DB.prepare(createTableSQL(table, columns)).run();
        await ensureListColumns(env, table, columns);
        // Giai ten don vi -> don_vi_id (khong dau, khong phan biet hoa/thuong).
        // Khop chinh xac truoc; neu khong co thi khop "ten don vi chua cum tu"
        // (VD: "Van Don" -> "VNPT Van Don - Co To", "Dia ban" ghi "Ha Long"
        // -> "VNPT Ha Long") vi file kenh/CBCNV ghi quan/huyen/dia ban.
        const normU = (s) => String(s == null ? "" : s).trim().toLowerCase()
          .normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d")
          .replace(/[–—−‐‒]/g, "-").replace(/\s+/g, " ").replace(/\s*-\s*/g, "-");
        const units = (await env.DB.prepare("SELECT id, ten_don_vi FROM don_vi").all()).results || [];
        const unitMap = {};
        for (const u of units) unitMap[normU(u.ten_don_vi)] = u.id;
        const resolveUnitId = (text) => {
          const n = normU(text);
          if (!n) return null;
          if (unitMap[n] != null) return unitMap[n];
          for (const u of units) {
            if (normU(u.ten_don_vi).includes(n)) return u.id;
          }
          return null;
        };
        // Giai "Loai diem ban" -> "Hang kenh" qua bang dinh nghia loai_kenh_ban
        // (chi ap dung cho import danh sach kenh ban).
        let hangMap = new Map();
        if (isKenh) {
          try {
            await ensureLoaikenh(env);
            const defs = (await env.DB.prepare("SELECT loai_diem_ban, hang_kenh FROM loai_kenh_ban").all()).results || [];
            for (const d of defs) {
              const k = normU(d.loai_diem_ban);
              if (k && !hangMap.has(k)) hangMap.set(k, d.hang_kenh);
            }
          } catch (e) { /* chua co bang dinh nghia -> khong map */ }
        }
        const sql =
          'INSERT INTO "' + table + '" (' + colNames.map((n) => '"' + n + '"').join(", ") +
          ", imported_by) VALUES (" + colNames.map(() => "?").join(", ") + ", ?)";
        let unmapped = 0;
        if (isKenh) {
          for (const row of rows) {
            const raw = row.loai_kenh;
            if (raw !== undefined && raw !== null && String(raw).trim() !== "" && !hangMap.has(normU(raw))) unmapped++;
          }
        }
        let inserted = 0;
        const CHUNK = 100;
        for (let i = 0; i < rows.length; i += CHUNK) {
          const batch = rows.slice(i, i + CHUNK).map((row) => {
            const vals = colNames.map((n) => {
              if (n === "don_vi_id") {
                return resolveUnitId(row.don_vi || row.quan_huyen);
              }
              if (n === "hang_kenh") {
                const raw = row.loai_kenh;
                if (raw === undefined || raw === null || String(raw).trim() === "") return null;
                return hangMap.get(normU(raw)) || null;
              }
              const v = row[n];
              return v === undefined || v === null ? null : String(v).trim();
            });
            vals.push(me.username);
            return env.DB.prepare(sql).bind(...vals);
          });
          await env.DB.batch(batch);
          inserted += batch.length;
        }
        return json({ ok: true, table, inserted, mode, unmapped, skipped_empty_id: skippedEmptyId });
      }

      // ---- Cau hinh loai kenh ban (module 5.7, chi admin) ----
      // Bang dinh nghia: Loai diem ban -> Hang kenh. He thong tra bang nay
      // khi import danh sach kenh ban de xac dinh hang kenh tung diem ban.
      if (path === "/api/loai-kenh-ban" && method === "GET") {
        if (!isAdminLike) return err("Chi admin/subadmin moi duoc xem cau hinh loai kenh ban", 403);
        await ensureLoaikenh(env);
        const res = await env.DB.prepare("SELECT id, loai_diem_ban, hang_kenh FROM loai_kenh_ban ORDER BY loai_diem_ban").all();
        return json({ ok: true, rows: res.results || [] });
      }
      if (path === "/api/loai-kenh-ban" && method === "POST") {
        if (!isAdminLike) return err("Chi admin/subadmin moi duoc sua cau hinh loai kenh ban", 403);
        const b = await readBody(request);
        const id = Number(b.id) || 0;
        const loai = String(b.loai_diem_ban || "").trim();
        const hang = String(b.hang_kenh || "").trim();
        if (!loai || !hang) return err("Nhap du Loai diem ban va Hang kenh", 422);
        await ensureLoaikenh(env);
        const all = (await env.DB.prepare("SELECT id, loai_diem_ban FROM loai_kenh_ban").all()).results || [];
        const nk = normKbKey(loai);
        const dup = all.find((r) => r.id !== id && r.loai_diem_ban !== loai && normKbKey(r.loai_diem_ban) === nk);
        if (dup) return err("Da co dinh nghia tuong tu cho: " + dup.loai_diem_ban, 409);
        if (id) {
          const ex = await env.DB.prepare("SELECT id FROM loai_kenh_ban WHERE id = ?").bind(id).first();
          if (!ex) return err("Dinh nghia khong ton tai", 404);
          await env.DB.prepare("UPDATE loai_kenh_ban SET loai_diem_ban = ?, hang_kenh = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?").bind(loai, hang, id).run();
          return json({ ok: true, id });
        }
        const r = await env.DB.prepare("INSERT INTO loai_kenh_ban (loai_diem_ban, hang_kenh) VALUES (?, ?) ON CONFLICT(loai_diem_ban) DO UPDATE SET hang_kenh = excluded.hang_kenh, updated_at = CURRENT_TIMESTAMP").bind(loai, hang).run();
        return json({ ok: true, id: (r.meta && r.meta.last_row_id) || 0 });
      }
      if (path === "/api/loai-kenh-ban" && method === "DELETE") {
        if (!isAdminLike) return err("Chi admin/subadmin moi duoc xoa cau hinh loai kenh ban", 403);
        const id = Number(new URL(request.url).searchParams.get("id")) || 0;
        if (!id) return err("Thieu id", 422);
        await ensureLoaikenh(env);
        await env.DB.prepare("DELETE FROM loai_kenh_ban WHERE id = ?").bind(id).run();
        return json({ ok: true });
      }
      if (path === "/api/loai-kenh-ban/ap-dung" && method === "POST") {
        if (!isAdminLike) return err("Chi admin/subadmin moi duoc ap dung hang kenh", 403);
        const b = await readBody(request);
        const thang = Number(b.thang), nam = Number(b.nam);
        if (!thang || thang < 1 || thang > 12 || !nam) return err("Thang/nam khong hop le", 422);
        const table = KENH_BAN_PREFIX + "_" + String(thang).padStart(2, "0") + nam;
        const ex = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name = ?").bind(table).first();
        if (!ex) return err("Chua co bang danh sach kenh ban thang " + thang + "/" + nam, 404);
        await ensureLoaikenh(env);
        await ensureListColumns(env, table, KENH_BAN_COLS);
        const defs = (await env.DB.prepare("SELECT loai_diem_ban, hang_kenh FROM loai_kenh_ban").all()).results || [];
        const hangMap2 = new Map();
        for (const d of defs) {
          const k = normKbKey(d.loai_diem_ban);
          if (k && !hangMap2.has(k)) hangMap2.set(k, d.hang_kenh);
        }
        const rows = (await env.DB.prepare('SELECT id, loai_kenh FROM "' + table + '"').all()).results || [];
        let mapped = 0, unmapped = 0;
        const batch = [];
        for (const r of rows) {
          const raw = r.loai_kenh;
          if (raw === undefined || raw === null || String(raw).trim() === "") continue;
          const h = hangMap2.get(normKbKey(raw));
          if (!h) { unmapped++; continue; }
          batch.push(env.DB.prepare('UPDATE "' + table + '" SET hang_kenh = ? WHERE id = ?').bind(h, r.id));
          mapped++;
        }
        if (batch.length) await env.DB.batch(batch);
        return json({ ok: true, table, total: rows.length, mapped, unmapped });
      }

      // ---- Dong bo kenh ban tu bang danh sach kenh ban da import ----
      // Admin chon 1 bang kenh_ban_MMYYYY; dong bo THAY THE toan bo danh sach
      // diem ban (nguoi_dung role='user'): co trong bang moi -> tao moi/cap nhat;
      // ma kenh khong co trong bang moi -> xoa tai khoan.
      // dry_run=true: chi tra ke hoach (tao/cap nhat/xoa/bo qua), khong ghi.
      if (path === "/api/kenh-ban/sync" && method === "POST") {
        if (!isAdminLike) return err("Chi admin/subadmin moi duoc dong bo kenh ban", 403);
        const b = await readBody(request);
        const thang = Number(b.thang), nam = Number(b.nam);
        const dryRun = b.dry_run === true || b.dry_run === "true";
        if (!thang || thang < 1 || thang > 12 || !nam) return err("Thang/nam khong hop le", 422);
        const table = KENH_BAN_PREFIX + "_" + String(thang).padStart(2, "0") + nam;
        const ex = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name = ?").bind(table).first();
        if (!ex) return err("Chua co bang danh sach kenh ban thang " + thang + "/" + nam, 404);
        const kbRows = (await env.DB.prepare('SELECT * FROM "' + table + '"').all()).results || [];
        const users = (await env.DB.prepare("SELECT * FROM nguoi_dung WHERE role = 'user'").all()).results || [];
        const usedUsernames = new Set((await env.DB.prepare("SELECT username FROM nguoi_dung").all()).results.map((x) => String(x.username || "").trim()).filter(Boolean));
        const trim = (v) => String(v == null ? "" : v).trim();
        const usersByCode = new Map();
        for (const u of users) {
          const c = trim(u.ma_kenh);
          if (c && !usersByCode.has(c)) usersByCode.set(c, u);
        }
        const matchedIds = new Set();
        const plannedNames = new Set();
        const plan = [];
        let skipped = 0;
        for (const r of kbRows) {
          // Khop tai khoan CHI theo ma kenh. Ma kenh lay tu cot ID diem ban
          // HRM (id_hrm) truoc, roi moi den Ma diem ban (ma_kenh) va IDDAILY;
          // khi khop van thu ca 3 cot (de tai khoan da co khong bi xoa oan).
          // So Eload chi la truong du lieu duoc dong bo theo, khong dung de
          // nhan dien diem ban.
          const codes = [r.id_hrm, r.ma_kenh, r.iddaily].map(trim).filter(Boolean);
          let u = null;
          for (const c of codes) { if (usersByCode.has(c)) { u = usersByCode.get(c); break; } }
          if (u) { matchedIds.add(u.id); plan.push({ action: "update", user: u, row: r }); }
          else if (!codes.length) skipped++;
          else if (usedUsernames.has(codes[0]) || plannedNames.has(codes[0])) skipped++;
          else { plannedNames.add(codes[0]); plan.push({ action: "create", row: r }); }
        }
        const toDelete = users.filter((u) => !matchedIds.has(u.id));
        const createdSample = plan.filter((p) => p.action === "create").slice(0, 5).map((p) => trim(p.row.ten_diem_ban) || trim(p.row.ma_kenh) || trim(p.row.id_hrm) || trim(p.row.iddaily));
        const deletedSample = toDelete.slice(0, 5).map((u) => (trim(u.ho_ten) || trim(u.username)) + (trim(u.ma_kenh) ? " (" + trim(u.ma_kenh) + ")" : ""));
        const createdN = plan.filter((p) => p.action === "create").length;
        const updatedN = plan.filter((p) => p.action === "update").length;
        if (dryRun) {
          return json({ ok: true, table, dry_run: true, total_rows: kbRows.length, total_users: users.length,
            created: createdN, updated: updatedN, deleted: toDelete.length, skipped,
            created_sample: createdSample, deleted_sample: deletedSample });
        }
        // --- Ap dung ---
        let created = 0, updated = 0, deleted = 0;
        for (const p of plan) {
          if (p.action === "update") {
            const u = p.user, r = p.row;
            const rawLoai = trim(r.hang_kenh) || trim(r.loai_kenh);
            const latP = parseCoordField(r.lat, -90, 90);
            const lngP = parseCoordField(r.lng, -180, 180);
            await env.DB.prepare(
              "UPDATE nguoi_dung SET ho_ten = ?, don_vi_id = ?, loai_kenh = ?, so_eload = ?, lat = ?, lng = ? WHERE id = ?"
            ).bind(
              trim(r.ten_diem_ban) || u.ho_ten,
              (r.don_vi_id !== null && r.don_vi_id !== undefined && r.don_vi_id !== "") ? Number(r.don_vi_id) : u.don_vi_id,
              rawLoai ? (normLoaiKenh(rawLoai) || rawLoai) : u.loai_kenh,
              trim(r.so_eload) || u.so_eload,
              (!latP.error && latP.val !== null) ? latP.val : u.lat,
              (!lngP.error && lngP.val !== null) ? lngP.val : u.lng,
              u.id
            ).run();
            updated++;
          } else {
            const r = p.row;
            const code = [r.id_hrm, r.ma_kenh, r.iddaily].map(trim).filter(Boolean)[0];
            const salt = randomSalt();
            const hash = await hashPassword("Vnpt@2026", salt);
            const rawLoai = trim(r.hang_kenh) || trim(r.loai_kenh);
            const latP = parseCoordField(r.lat, -90, 90);
            const lngP = parseCoordField(r.lng, -180, 180);
            await env.DB.prepare(
              "INSERT INTO nguoi_dung (ma_kenh, ho_ten, username, password_hash, salt, role, so_eload, so_vi, ten_nhan_vien, sdt_nhan_vien, ma_hrm, ma_nhan_vien, chuc_danh, don_vi_id, leader_id, loai_kenh, can_import, modules, lat, lng) VALUES (?, ?, ?, ?, ?, 'user', ?, '', '', '', '', '', '', ?, NULL, ?, 0, ?, ?, ?)"
            ).bind(
              code, trim(r.ten_diem_ban) || code, code, hash, salt, trim(r.so_eload),
              (r.don_vi_id !== null && r.don_vi_id !== undefined && r.don_vi_id !== "") ? Number(r.don_vi_id) : null,
              rawLoai ? (normLoaiKenh(rawLoai) || rawLoai) : "",
              JSON.stringify(DEFAULT_MODULES),
              latP.error ? null : latP.val, lngP.error ? null : lngP.val
            ).run();
            created++;
          }
        }
        for (const u of toDelete) {
          if (u.id === me.id) { skipped++; continue; }
          const leadRef = await env.DB.prepare("SELECT COUNT(*) AS c FROM nguoi_dung WHERE leader_id = ?").bind(u.id).first();
          if (leadRef && leadRef.c > 0) { skipped++; continue; }
          await env.DB.prepare("DELETE FROM nguoi_dung WHERE id = ?").bind(u.id).run();
          deleted++;
        }
        return json({ ok: true, table, created, updated, deleted, skipped, total_rows: kbRows.length, total_users: users.length });
      }

      // ---- Bao cao thong ke ----
      // Danh sach diem ban cho bo loc "Theo diem ban" trong Bao cao thong ke.
      // Admin/subadmin: toan bo diem ban; lanh dao (va chuyen vien tuong
      // duong): diem ban trong cay don vi cua minh; con lai: chi chinh minh.
      if (path === "/api/pos-list" && method === "GET") {
        if (!hasModule(me, "reports")) return err("Tai khoan khong co quyen xem bao cao", 403);
        let sql, binds;
        if (isPrivileged) {
          sql = "SELECT u.id, u.ma_kenh, u.ho_ten, u.username, u.don_vi_id, d.ten_don_vi AS don_vi_ten FROM nguoi_dung u LEFT JOIN don_vi d ON d.id = u.don_vi_id WHERE u.role = 'user' ORDER BY u.ho_ten";
          binds = [];
        } else if (isLeaderLike && me.don_vi_id) {
          sql = unitSubtreeCTE() + " SELECT u.id, u.ma_kenh, u.ho_ten, u.username, u.don_vi_id, d.ten_don_vi AS don_vi_ten FROM nguoi_dung u LEFT JOIN don_vi d ON d.id = u.don_vi_id WHERE u.role = 'user' AND u.don_vi_id IN (SELECT id FROM subtree) ORDER BY u.ho_ten";
          binds = [me.don_vi_id];
        } else {
          sql = "SELECT u.id, u.ma_kenh, u.ho_ten, u.username, u.don_vi_id, d.ten_don_vi AS don_vi_ten FROM nguoi_dung u LEFT JOIN don_vi d ON d.id = u.don_vi_id WHERE u.id = ?";
          binds = [me.id];
        }
        const res = await env.DB.prepare(sql).bind(...binds).all();
        return json({ ok: true, list: res.results || [] });
      }
      if (path === "/api/reports/summary" && method === "GET") {
        if (!hasModule(me, "reports") && !hasModule(me, "dashboard")) return err("Tai khoan khong co quyen xem bao cao", 403);
        const from = url.searchParams.get("from") || "0000-01-01";
        const to = url.searchParams.get("to") || "9999-12-31";
        const group = url.searchParams.get("group") || "day";
        const loai = (url.searchParams.get("loai") || "ALL").toUpperCase();
        const statusFilter = parseStatusFilter(url.searchParams.get("trang_thai"));
        const r = await resolveScopeUnit(env, me, isLeaderLike, isPrivileged, url.searchParams.get("don_vi"));
        if (!r.ok) return err(r.msg, r.code);
        const pr = await resolvePosUser(env, me, isPrivileged, isLeaderLike, url.searchParams.get("diem_ban"));
        if (!pr.ok) return err(pr.msg, pr.code);
        const d = await aggregateSummary(env, me, isPrivileged, isUnitScoped, { from, to, group, loai, scopeUnit: r.unit, statusFilter, posUser: pr.pos });
        return json({ ok: true, ...d, pos: pr.pos ? { id: pr.pos.id, ho_ten: pr.pos.ho_ten, username: pr.pos.username } : null });
      }
      // Tong hop theo don vi: moi dong la tong so lieu cua cac diem ban thuoc
      // don vi do (map qua so_eload/so_vi/ma_kenh/ma_hrm-sdt). Admin/subadmin
      // thay toan bo don vi; lanh dao chi thay cac don vi trong cay cua minh.
      if (path === "/api/reports/by-unit" && method === "GET") {
        if (!hasModule(me, "reports")) return err("Tai khoan khong co quyen xem bao cao", 403);
        if (!isPrivileged && !isLeaderLike) return err("Chi admin/subadmin/lanh dao moi xem duoc bao cao theo don vi", 403);
        const from = url.searchParams.get("from") || "0000-01-01";
        const to = url.searchParams.get("to") || "9999-12-31";
        const loai = (url.searchParams.get("loai") || "ALL").toUpperCase();
        const statusFilter = parseStatusFilter(url.searchParams.get("trang_thai"));
        const pr = await resolvePosUser(env, me, isPrivileged, isLeaderLike, url.searchParams.get("diem_ban"));
        if (!pr.ok) return err(pr.msg, pr.code);
        const posUser = pr.pos;
        let units;
        if (posUser && posUser.don_vi_id) {
          // Loc theo diem ban: chi hien dong don vi cua diem ban do
          units = (await env.DB.prepare("SELECT id, ma_don_vi, ten_don_vi, parent_id FROM don_vi WHERE id = ?").bind(posUser.don_vi_id).all()).results || [];
        } else if (isPrivileged) {
          units = (await env.DB.prepare("SELECT id, ma_don_vi, ten_don_vi, parent_id FROM don_vi ORDER BY ten_don_vi").all()).results || [];
        } else {
          units = (await env.DB.prepare(unitSubtreeCTE() + " SELECT d.id, d.ma_don_vi, d.ten_don_vi, d.parent_id FROM don_vi d WHERE d.id IN (SELECT id FROM subtree) ORDER BY d.ten_don_vi").bind(me.don_vi_id).all()).results || [];
        }
        const out = [];
        for (const u of units) {
          const d = await aggregateSummary(env, me, isPrivileged, isUnitScoped, { from, to, group: "month", loai, scopeUnit: u.id, statusFilter, posUser });
          out.push({ don_vi_id: u.id, ma_don_vi: u.ma_don_vi, ten_don_vi: u.ten_don_vi, so_giao_dich: d.tong_giao_dich, tong_tien: d.tong_tien });
        }
        return json({ ok: true, units: out, pos: posUser ? { id: posUser.id, ho_ten: posUser.ho_ten, username: posUser.username } : null });
      }
      // Dashboard ban hang: tong hop phat trien thue bao di dong + doanh thu ban
      // goi di dong phat trien moi (truoc thue = gia goi / 1,1) theo don vi va
      // theo diem ban. Loai du lieu do admin thiet ke trong module Cai dat
      // (map 5 cot sales_*: ten don vi, so eload, ma kenh, gia goi, so luong).
      // NGUYEN TAC MAP: theo don vi -> can cu ten don vi trong du lieu; theo
      // diem ban -> can cu ma kenh hoac so eload; chi tinh cac thue bao do
      // tai khoan Eload cua diem ban (role='user') phat trien.
      // Ke hoach kinh doanh theo thang + don vi: PSSL / san luong thue bao / doanh thu.
      // don_vi_id = 0 la muc "Toan tinh" (tuong thich du lieu ke hoach PSSL cu).
      const KEHOACH_DDL = "CREATE TABLE IF NOT EXISTS ke_hoach (thang TEXT NOT NULL, don_vi_id INTEGER NOT NULL DEFAULT 0, loai TEXT NOT NULL, so_luong REAL NOT NULL DEFAULT 0, updated_by TEXT, updated_at TEXT, PRIMARY KEY (thang, don_vi_id, loai))";
      async function ensureKeHoach(env) {
        await env.DB.prepare(KEHOACH_DDL).run();
        try {
          const old = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='ke_hoach_pssl'").first();
          if (old) {
            await env.DB.prepare("INSERT OR IGNORE INTO ke_hoach (thang, don_vi_id, loai, so_luong, updated_by, updated_at) SELECT thang, 0, 'pssl', so_luong, updated_by, updated_at FROM ke_hoach_pssl").run();
            await env.DB.prepare("DROP TABLE ke_hoach_pssl").run();
          }
        } catch (e) { /* bo qua */ }
      }
      const KEHOACH_LOAI = ["pssl", "subs", "revenue"];
      if (path === "/api/ke-hoach" && method === "GET") {
        if (!hasModule(me, "salesdash") && !hasModule(me, "import")) return err("Tai khoan khong co quyen xem ke hoach", 403);
        const thang = String(url.searchParams.get("thang") || "").trim();
        const loai = String(url.searchParams.get("loai") || "").trim();
        if (!/^\d{4}-\d{2}$/.test(thang)) return err("Thang khong hop le (YYYY-MM)", 422);
        if (loai && !KEHOACH_LOAI.includes(loai)) return err("Loai ke hoach khong hop le", 422);
        await ensureKeHoach(env);
        const binds = loai ? [thang, loai] : [thang];
        const r = await env.DB.prepare("SELECT don_vi_id, loai, so_luong FROM ke_hoach WHERE thang = ?" + (loai ? " AND loai = ?" : "")).bind(...binds).all();
        return json({ ok: true, thang, plans: r.results || [] });
      }
      if (path === "/api/ke-hoach" && method === "PUT") {
        if (!isAdminLike) return err("Chi admin/subadmin moi duoc giao ke hoach", 403);
        const b = await readBody(request);
        const thang = String(b.thang || "").trim();
        const loai = String(b.loai || "").trim();
        const items = Array.isArray(b.items) ? b.items : [];
        if (!/^\d{4}-\d{2}$/.test(thang)) return err("Thang khong hop le (YYYY-MM)", 422);
        if (!KEHOACH_LOAI.includes(loai)) return err("Loai ke hoach khong hop le", 422);
        await ensureKeHoach(env);
        const stmt = env.DB.prepare("INSERT INTO ke_hoach (thang, don_vi_id, loai, so_luong, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(thang, don_vi_id, loai) DO UPDATE SET so_luong = excluded.so_luong, updated_by = excluded.updated_by, updated_at = excluded.updated_at");
        const batch = items.map((it) => stmt.bind(thang, Math.max(0, Math.round(Number(it.don_vi_id) || 0)), loai, Math.max(0, Number(it.so_luong) || 0), me.username || "", saigonNow()));
        if (batch.length) await env.DB.batch(batch);
        return json({ ok: true, thang, loai, saved: batch.length });
      }
      // Parse so lieu ke hoach: number tu Excel dung truc tiep; chuoi thi hieu
      // dinh dang Viet ("16.190.000" -> 16190000, "16,19" -> 16.19).
      // LUU Y: khong duoc xoa dau cham cua number (VD 130800000.00000001 la
      // dau thap phan, xoa di se nhan gia tri len hang nghin lan).
      const parsePlanNum = (v) => {
        if (typeof v === "number") return v;
        const s = String(v == null ? "" : v).trim().replace(/\s+/g, "");
        if (!s) return NaN;
        if (s.includes(",")) return Number(s.replace(/\./g, "").replace(",", "."));
        if (s.includes(".")) {
          const parts = s.split(".");
          if (parts.length > 1 && parts.slice(1).every((q) => /^\d{3}$/.test(q))) return Number(parts.join(""));
          return Number(s);
        }
        return Number(s);
      };
      if (path === "/api/ke-hoach/import" && method === "POST") {
        if (!isAdminLike) return err("Chi admin/subadmin moi duoc import ke hoach", 403);
        const b = await readBody(request);
        const nam = parseInt(b.nam, 10);
        const loai = String(b.loai || "").trim();
        const mode = ["create", "update", "replace"].includes(b.mode) ? b.mode : "create";
        const rows = Array.isArray(b.rows) ? b.rows : [];
        if (!nam || nam < 2000 || nam > 2100) return err("Nam ke hoach khong hop le", 422);
        if (!KEHOACH_LOAI.includes(loai)) return err("Loai ke hoach khong hop le", 422);
        await ensureKeHoach(env);
        const normU2 = (s) => String(s == null ? "" : s).trim().toLowerCase()
          .normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d")
          .replace(/[–—−‐‒]/g, "-").replace(/\s+/g, " ").replace(/\s*-\s*/g, "-");
        const allUnits = (await env.DB.prepare("SELECT id, ten_don_vi FROM don_vi").all()).results || [];
        const nameToId = {};
        for (const u of allUnits) nameToId[normU2(u.ten_don_vi)] = u.id;
        if (mode === "replace") {
          await env.DB.prepare("DELETE FROM ke_hoach WHERE substr(thang, 1, 4) = ? AND loai = ?").bind(String(nam), loai).run();
        }
        const exRows = (await env.DB.prepare("SELECT thang, don_vi_id FROM ke_hoach WHERE substr(thang, 1, 4) = ? AND loai = ?").bind(String(nam), loai).all()).results || [];
        const existed = new Set(exRows.map((r) => r.thang + "|" + r.don_vi_id));
        let created = 0, updated = 0, skipped = 0;
        const errors = [];
        const up = env.DB.prepare("INSERT INTO ke_hoach (thang, don_vi_id, loai, so_luong, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(thang, don_vi_id, loai) DO UPDATE SET so_luong = excluded.so_luong, updated_by = excluded.updated_by, updated_at = excluded.updated_at");
        const batch = [];
        const nowS2 = saigonNow(), by = me.username || "";
        for (const r of rows) {
          const uname = String(r.don_vi == null ? "" : r.don_vi).trim();
          if (!uname) continue;
          const nu = normU2(uname);
          let duid = null;
          if (nu === "toan tinh") duid = 0;
          else if (nu === "chua xac dinh") { skipped++; continue; }
          else if (nameToId[nu] != null) duid = nameToId[nu];
          else { errors.push({ don_vi: uname, reason: "Không tìm thấy đơn vị" }); continue; }
          const months = Array.isArray(r.months) ? r.months : [];
          for (let m = 1; m <= 12; m++) {
            const v = months[m - 1];
            if (v === "" || v == null) continue;
            const num = parsePlanNum(v);
            if (!isFinite(num) || num < 0) { errors.push({ don_vi: uname, reason: "Tháng " + m + ": giá trị không hợp lệ" }); continue; }
            const thang = nam + "-" + String(m).padStart(2, "0");
            const key = thang + "|" + duid;
            if (mode === "create" && existed.has(key)) { skipped++; continue; }
            if (existed.has(key)) updated++; else { created++; existed.add(key); }
            batch.push(up.bind(thang, duid, loai, num, by, nowS2));
          }
        }
        for (let i = 0; i < batch.length; i += 40) {
          const chunk = batch.slice(i, i + 40);
          if (chunk.length) await env.DB.batch(chunk);
        }
        return json({ ok: true, nam, loai, mode, created, updated, skipped, errors: errors.slice(0, 50) });
      }
      // ---- Ke hoach TTCSKH (Dashboard TTCSKH) ----
      // Bang ke_hoach_ttcskh: ke hoach doanh thu / thue bao theo thang, cho tap the
      // (loai='tap_the', doi_tuong='TOAN TTCSKH' hoac ten to/nhom) va ca nhan
      // (loai='ca_nhan', doi_tuong=ten dien thoai vien), theo 4 chuong trinh OB:
      // CKN (gia han chu ky ngan), CKD (gia han chu ky dai), BG (ban goi),
      // HVC (gia han/ban goi tap thue bao HVC).
      const KHTTCSKH_DDL = "CREATE TABLE IF NOT EXISTS ke_hoach_ttcskh (thang TEXT NOT NULL, loai TEXT NOT NULL, doi_tuong TEXT NOT NULL, chuong_trinh TEXT NOT NULL, chi_tieu TEXT NOT NULL, so_luong REAL NOT NULL DEFAULT 0, updated_by TEXT, updated_at TEXT, PRIMARY KEY (thang, loai, doi_tuong, chuong_trinh, chi_tieu))";
      async function ensureKhTtcskh(env) { await env.DB.prepare(KHTTCSKH_DDL).run(); }
      const KHTTCSKH_CT = ["CKN", "CKD", "BG", "HVC"];
      const KHTTCSKH_CHITIEU = ["doanh_thu", "thue_bao"];
      const KHTTCSKH_LOAI = ["tap_the", "ca_nhan"];
      if (path === "/api/ke-hoach-ttcskh" && method === "GET") {
        if (!isAdminLike) return err("Chi admin/subadmin moi duoc xem ke hoach TTCSKH", 403);
        const nam = String(url.searchParams.get("nam") || "").trim();
        const loai = String(url.searchParams.get("loai") || "").trim();
        const chuong_trinh = String(url.searchParams.get("chuong_trinh") || "").trim();
        const chi_tieu = String(url.searchParams.get("chi_tieu") || "").trim();
        if (nam && !/^\d{4}$/.test(nam)) return err("Nam khong hop le", 422);
        if (loai && !KHTTCSKH_LOAI.includes(loai)) return err("Loai ke hoach khong hop le", 422);
        if (chuong_trinh && !KHTTCSKH_CT.includes(chuong_trinh)) return err("Chuong trinh khong hop le", 422);
        if (chi_tieu && !KHTTCSKH_CHITIEU.includes(chi_tieu)) return err("Chi tieu khong hop le", 422);
        await ensureKhTtcskh(env);
        const conds = [], binds = [];
        if (nam) { conds.push("substr(thang, 1, 4) = ?"); binds.push(nam); }
        if (loai) { conds.push("loai = ?"); binds.push(loai); }
        if (chuong_trinh) { conds.push("chuong_trinh = ?"); binds.push(chuong_trinh); }
        if (chi_tieu) { conds.push("chi_tieu = ?"); binds.push(chi_tieu); }
        const r = await env.DB.prepare("SELECT thang, loai, doi_tuong, chuong_trinh, chi_tieu, so_luong FROM ke_hoach_ttcskh" + (conds.length ? " WHERE " + conds.join(" AND ") : "") + " ORDER BY thang, loai, doi_tuong, chuong_trinh, chi_tieu").bind(...binds).all();
        return json({ ok: true, plans: r.results || [] });
      }
      if (path === "/api/ke-hoach-ttcskh" && method === "PUT") {
        if (!isAdminLike) return err("Chi admin/subadmin moi duoc giao ke hoach TTCSKH", 403);
        const b = await readBody(request);
        const thang = String(b.thang || "").trim();
        const loai = String(b.loai || "").trim();
        const items = Array.isArray(b.items) ? b.items : [];
        if (!/^\d{4}-\d{2}$/.test(thang)) return err("Thang khong hop le (YYYY-MM)", 422);
        if (!KHTTCSKH_LOAI.includes(loai)) return err("Loai ke hoach khong hop le", 422);
        await ensureKhTtcskh(env);
        const stmt = env.DB.prepare("INSERT INTO ke_hoach_ttcskh (thang, loai, doi_tuong, chuong_trinh, chi_tieu, so_luong, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(thang, loai, doi_tuong, chuong_trinh, chi_tieu) DO UPDATE SET so_luong = excluded.so_luong, updated_by = excluded.updated_by, updated_at = excluded.updated_at");
        const batch = [];
        for (const it of items) {
          const dt = String(it.doi_tuong || "").trim();
          const ct = String(it.chuong_trinh || "").trim();
          const ctieu = String(it.chi_tieu || "").trim();
          if (!dt || !KHTTCSKH_CT.includes(ct) || !KHTTCSKH_CHITIEU.includes(ctieu)) continue;
          batch.push(stmt.bind(thang, loai, dt, ct, ctieu, Math.max(0, Number(it.so_luong) || 0), me.username || "", saigonNow()));
        }
        if (batch.length) await env.DB.batch(batch);
        return json({ ok: true, thang, loai, saved: batch.length });
      }
      if (path === "/api/ke-hoach-ttcskh" && method === "DELETE") {
        if (!isAdminLike) return err("Chi admin/subadmin moi duoc xoa ke hoach TTCSKH", 403);
        const b = await readBody(request);
        const thang = String(b.thang || "").trim();
        const loai = String(b.loai || "").trim();
        const dt = String(b.doi_tuong || "").trim();
        const ct = String(b.chuong_trinh || "").trim();
        const ctieu = String(b.chi_tieu || "").trim();
        if (!/^\d{4}-\d{2}$/.test(thang) || !KHTTCSKH_LOAI.includes(loai) || !dt || !KHTTCSKH_CT.includes(ct) || !KHTTCSKH_CHITIEU.includes(ctieu)) return err("Thong tin xoa ke hoach khong hop le", 422);
        await ensureKhTtcskh(env);
        await env.DB.prepare("DELETE FROM ke_hoach_ttcskh WHERE thang = ? AND loai = ? AND doi_tuong = ? AND chuong_trinh = ? AND chi_tieu = ?").bind(thang, loai, dt, ct, ctieu).run();
        return json({ ok: true });
      }
      if (path === "/api/ke-hoach-ttcskh/import" && method === "POST") {
        if (!isAdminLike) return err("Chi admin/subadmin moi duoc import ke hoach TTCSKH", 403);
        const b = await readBody(request);
        const nam = parseInt(b.nam, 10);
        const loai = String(b.loai || "").trim();
        const chuong_trinh = String(b.chuong_trinh || "").trim();
        const chi_tieu = String(b.chi_tieu || "").trim();
        const mode = ["create", "update", "replace"].includes(b.mode) ? b.mode : "create";
        const rows = Array.isArray(b.rows) ? b.rows : [];
        if (!nam || nam < 2000 || nam > 2100) return err("Nam ke hoach khong hop le", 422);
        if (!KHTTCSKH_LOAI.includes(loai)) return err("Loai ke hoach khong hop le", 422);
        if (!KHTTCSKH_CT.includes(chuong_trinh)) return err("Chuong trinh khong hop le", 422);
        if (!KHTTCSKH_CHITIEU.includes(chi_tieu)) return err("Chi tieu khong hop le", 422);
        await ensureKhTtcskh(env);
        if (mode === "replace") {
          await env.DB.prepare("DELETE FROM ke_hoach_ttcskh WHERE substr(thang, 1, 4) = ? AND loai = ? AND chuong_trinh = ? AND chi_tieu = ?").bind(String(nam), loai, chuong_trinh, chi_tieu).run();
        }
        const exRows = (await env.DB.prepare("SELECT thang, doi_tuong FROM ke_hoach_ttcskh WHERE substr(thang, 1, 4) = ? AND loai = ? AND chuong_trinh = ? AND chi_tieu = ?").bind(String(nam), loai, chuong_trinh, chi_tieu).all()).results || [];
        const existed = new Set(exRows.map((r) => r.thang + "|" + r.doi_tuong));
        let created = 0, updated = 0, skipped = 0;
        const errors = [];
        const up = env.DB.prepare("INSERT INTO ke_hoach_ttcskh (thang, loai, doi_tuong, chuong_trinh, chi_tieu, so_luong, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(thang, loai, doi_tuong, chuong_trinh, chi_tieu) DO UPDATE SET so_luong = excluded.so_luong, updated_by = excluded.updated_by, updated_at = excluded.updated_at");
        const batch = [];
        const nowS3 = saigonNow(), by3 = me.username || "";
        for (const r of rows) {
          const dt = String(r.doi_tuong == null ? "" : r.doi_tuong).trim();
          if (!dt) continue;
          const months = Array.isArray(r.months) ? r.months : [];
          for (let m = 1; m <= 12; m++) {
            const v = months[m - 1];
            if (v === "" || v == null) continue;
            const num = parsePlanNum(v);
            if (!isFinite(num) || num < 0) { errors.push({ doi_tuong: dt, reason: "Tháng " + m + ": giá trị không hợp lệ" }); continue; }
            const thang = nam + "-" + String(m).padStart(2, "0");
            const key = thang + "|" + dt;
            if (mode === "create" && existed.has(key)) { skipped++; continue; }
            if (existed.has(key)) updated++; else { created++; existed.add(key); }
            batch.push(up.bind(thang, loai, dt, chuong_trinh, chi_tieu, num, by3, nowS3));
          }
        }
        for (let i = 0; i < batch.length; i += 40) {
          const chunk = batch.slice(i, i + 40);
          if (chunk.length) await env.DB.batch(chunk);
        }
        return json({ ok: true, nam, loai, chuong_trinh, chi_tieu, mode, created, updated, skipped, errors: errors.slice(0, 50) });
      }
      // ---- Dashboard TTCSKH ----
      // KHUNG TONG HOP (11/2026): cau truc phan hoi day du theo yeu cau — tap the
      // (4 chuong trinh CKN/CKD/BG/HVC + bo chi so tien trinh) va ca nhan (theo
      // chuong trinh / theo hinh thuc OB / chat luong cuoc goi). So lieu THUC HIEN
      // tam = 0 vi nguon du lieu OB (cuoc goi, gia han/ban goi) chua duoc dinh nghia
      // — anh se mo ta cau truc du lieu sau; luc do noi phan tong hop vao day.
      // Ke hoach TTCSKH (bang ke_hoach_ttcskh) thi doc that ngay tu bay gio.
      if (path === "/api/mobile-overview" && method === "GET") {
        if (!hasModule(me, "mobiledash")) return err("Tai khoan khong co quyen xem Dashboard TTCSKH", 403);
        const ky = url.searchParams.get("ky") === "nam" ? "nam" : "thang";
        const nowM = saigonNow();
        let thang = String(url.searchParams.get("thang") || "").trim();
        if (!/^\d{4}-\d{2}$/.test(thang)) thang = nowM.slice(0, 7);
        let nam = parseInt(url.searchParams.get("nam"), 10);
        if (!nam || nam < 2000 || nam > 2100) nam = Number(nowM.slice(0, 4));
        const months = [];
        let curMonths, prevMonths, trendMonths, periodLabel;
        if (ky === "nam") {
          for (let m = 1; m <= 12; m++) months.push(nam + "-" + String(m).padStart(2, "0"));
          curMonths = months.slice(); prevMonths = months.map((mk) => (nam - 1) + mk.slice(4));
          // Bieu do doanh thu: tu dau nam den thang hien tai — nam hien tai thi
          // cat cac thang tuong lai, nam da qua thi du 12 thang (14/11)
          trendMonths = Number(nam) === Number(nowM.slice(0, 4)) ? curMonths.filter((mk) => Number(mk.slice(5, 7)) <= Number(nowM.slice(5, 7))) : curMonths;
          periodLabel = "năm " + nam;
        } else {
          let y = Number(thang.slice(0, 4)), m = Number(thang.slice(5, 7));
          for (let i = 11; i >= 0; i--) { let mm = m - i, yy = y; while (mm <= 0) { mm += 12; yy--; } months.push(yy + "-" + String(mm).padStart(2, "0")); }
          curMonths = [months[11]]; prevMonths = [months[10]];
          // Bieu do doanh thu: tu dau nam den thang T — khong lay thang 12 nam truoc (14/11)
          trendMonths = [];
          for (let mm = 1; mm <= m; mm++) trendMonths.push(y + "-" + String(mm).padStart(2, "0"));
          periodLabel = "tháng " + Number(thang.slice(5, 7)) + "/" + thang.slice(0, 4);
        }
        await ensureKhTtcskh(env);
        const planRows = (await env.DB.prepare("SELECT thang, doi_tuong, chuong_trinh, chi_tieu, so_luong FROM ke_hoach_ttcskh WHERE loai = 'tap_the'").all()).results || [];
        const planTeam = {};
        // Ke hoach doanh thu anh nhap tinh bang TRIEU DONG (14/11) — nhan 1e6
        // de so sanh voi doanh thu thuc hien (dong). Chi tieu thue_bao giu nguyen.
        for (const r of planRows) {
          const k = r.thang + "|" + r.chuong_trinh + "|" + r.chi_tieu;
          planTeam[k] = (planTeam[k] || 0) + (Number(r.so_luong) || 0) * (r.chi_tieu === "doanh_thu" ? 1000000 : 1);
        }
        const planGet = (mk, ct, chi) => planTeam[mk + "|" + ct + "|" + chi] || 0;
        const planSum = (mks, ct, chi) => mks.reduce((a, mk) => a + planGet(mk, ct, chi), 0);
        const personRows = (await env.DB.prepare("SELECT thang, doi_tuong, chuong_trinh, chi_tieu, so_luong FROM ke_hoach_ttcskh WHERE loai = 'ca_nhan'").all()).results || [];
        const personPlan = {};
        const personSet = new Set();
        for (const r of personRows) {
          if (!curMonths.includes(r.thang)) continue;
          personSet.add(r.doi_tuong);
          const k = r.doi_tuong + "|" + r.chuong_trinh + "|" + r.chi_tieu;
          personPlan[k] = (personPlan[k] || 0) + (Number(r.so_luong) || 0) * (r.chi_tieu === "doanh_thu" ? 1000000 : 1);
        }
        const PROGS = [
          { code: "CKN", name: "Gia hạn gói chu kỳ ngắn" },
          { code: "CKD", name: "Gia hạn gói chu kỳ dài" },
          { code: "BG", name: "Bán gói" },
          { code: "HVC", name: "Gia hạn/bán gói tập thuê bao HVC" },
        ];
        const pct = (a, b) => (b > 0 ? Math.round((a / b) * 1000) / 10 : null);
        // ---- Tong hop so lieu that cho Dashboard TTCSKH (tap the) ----
        // Nguon (theo dac ta anh gui 14/11):
        // - OBCKN/OBCKD/OBBG/OBHVC_MMYYYY: doanh thu = SUM(cot doanh thu) / 1,1
        //   (truoc thue; lam tron sau khi chia), thue bao = COUNT(so_thue_bao).
        // - THCKN/THCKD/THBG/THHVC_MMYYYY: chi so tien trinh + ty le chuyen doi
        //   (ty le chuyen doi TINH TU SO LUONG tu 06/12/2026, khong doc cot ty le
        //   luu san trong file TH nua: tu = SL TB gia han/dang ky goi, mau = SL TB
        //   co ket noi thanh cong; cong don theo thang roi moi chia).
        // - IPCC_MMYYYY: binh quan so lan goi = tong_cuoc_goi_ra /
        //   tong_tb_can_thuc_hien theo tung chuong trinh (loc theo cot
        //   chuong_trinh_ob).
        // HVC dung ten cot rieng trong bang TH (THHVC khong co cac cot sl_tb_*
        // tuong ung): tong_tb_da_goi / tong_tb_dua_vao_ob_hvc /
        // tong_sl_tb_ket_noi_tc.
        const MOB_SRC = {
          CKN: { ob: "OBCKN", rev: "doanh_thu_dk_gh", th: "THCKN", called: "sl_tb_da_thuc_hien_ob", total: "sl_tb_dua_vao_ob", conn: "sl_tb_ket_noi_tc", num: "sl_tb_gia_han_dk_goi" },
          CKD: { ob: "OBCKD", rev: "doanh_thu_dk_gh", th: "THCKD", called: "sl_tb_da_thuc_hien_ob", total: "sl_tb_dua_vao_ob", conn: "sl_tb_ket_noi_tc", num: "sl_tb_gia_han_dk_goi" },
          BG: { ob: "OBBG", rev: "doanh_thu_dang_ky", th: "THBG", called: "sl_tb_da_thuc_hien_ob", total: "sl_tb_dua_vao_ob", conn: "sl_tb_ket_noi_tc", num: "sl_tb_dang_ky_goi" },
          HVC: { ob: "OBHVC", rev: "doanh_thu_dk_gh", th: "THHVC", called: "tong_tb_da_goi", total: "tong_tb_dua_vao_ob_hvc", conn: "tong_sl_tb_ket_noi_tc", num: "tong_sl_tb_dk_gh" },
        };
        const tableExists = async (name) => !!(await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name = ?").bind(name).first());
        const normProg = (v) => String(v || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d").replace(/Đ/g, "D").toLowerCase();
        const obCache = new Map();
        const obMonth = async (code, mk) => {
          const key = code + "|" + mk;
          if (obCache.has(key)) return obCache.get(key);
          const cfg = MOB_SRC[code];
          const out = { subs: 0, rev: 0, exists: false };
          const table = monthTableName(cfg.ob, mk);
          if (table && (await tableExists(table))) {
            const r = await env.DB.prepare('SELECT COUNT(so_thue_bao) AS subs, COALESCE(SUM("' + cfg.rev + '"), 0) AS rev FROM "' + table + '"').first();
            out.subs = Number(r?.subs) || 0;
            out.rev = Math.round((Number(r?.rev) || 0) / 1.1); // doanh thu truoc thue
            out.exists = true;
          }
          obCache.set(key, out);
          return out;
        };
        const obSum = async (code, mks) => {
          let subs = 0, rev = 0, exists = false;
          for (const mk of mks) { const o = await obMonth(code, mk); subs += o.subs; rev += o.rev; exists = exists || o.exists; }
          return { subs, rev, exists };
        };
        // So sanh T-1 CUNG NGAY (14/11): neu ky dang xem chua ket thuc (thang T
        // la thang hien tai / nam Y la nam hien tai) thi ky truoc chi tinh den
        // cung ngay trong thang — VD: hom nay 14/11 thi T-1 chi tinh den 14/10.
        // Ky da ket thuc thi lay tron ky truoc. Ngay lay tu cot ngay_mo_dv
        // (co o ca 4 bang OB); dong khong doc duoc ngay thi bo qua.
        const nowY = Number(nowM.slice(0, 4)), curMo = Number(nowM.slice(5, 7)), nowD = Number(nowM.slice(8, 10));
        const isCurrentPeriod = ky === "nam" ? Number(nam) === nowY : thang === nowM.slice(0, 7);
        const prevCutFor = (mk) => {
          if (!isCurrentPeriod) return null;
          if (ky === "thang") return nowD; // prevMonths chi co 1 thang T-1
          const mm = Number(mk.slice(5, 7));
          if (mm > curMo) return "skip"; // thang doi chieu sau thang hien tai thi bo qua
          if (mm === curMo) return nowD;
          return null;
        };
        const dayOf = (v) => {
          if (v == null) return null;
          const str = String(v).trim();
          if (!str) return null;
          let m = str.match(/^(\d{4})-(\d{1,2})-(\d{1,2})/); // ISO 2026-10-14
          if (m) return Number(m[3]);
          m = str.match(/^(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{2,4})/); // 14/10/2026
          if (m) return Number(m[1]);
          if (/^\d{5}$/.test(str)) { // so serial Excel
            const n = Number(str);
            if (n >= 30000 && n <= 80000) return new Date(Math.round((n - 25569) * 86400 * 1000)).getUTCDate();
          }
          const d = new Date(str); // chuoi Date cua JS
          return Number.isNaN(d.getTime()) ? null : d.getDate();
        };
        const obMonthCut = async (code, mk, dayCut) => {
          const cfg = MOB_SRC[code];
          const table = monthTableName(cfg.ob, mk);
          const out = { subs: 0, rev: 0, exists: false };
          if (!table || !(await tableExists(table))) return out;
          out.exists = true;
          const cols = (await env.DB.prepare('PRAGMA table_info("' + table + '")').all()).results || [];
          if (!cols.some((c) => c.name === "ngay_mo_dv")) return obMonth(code, mk); // khong co cot ngay thi lay tron thang
          const rows = (await env.DB.prepare('SELECT so_thue_bao, "' + cfg.rev + '" AS rev, ngay_mo_dv FROM "' + table + '"').all()).results || [];
          let revSum = 0;
          for (const r of rows) {
            const d = dayOf(r.ngay_mo_dv);
            if (d == null || d > dayCut) continue;
            if (r.so_thue_bao != null) out.subs += 1;
            revSum += Number(r.rev) || 0;
          }
          out.rev = Math.round(revSum / 1.1);
          return out;
        };
        const prevSum = async (code) => {
          let subs = 0, rev = 0, exists = false;
          for (const mk of prevMonths) {
            const cut = prevCutFor(mk);
            if (cut === "skip") continue;
            const o = cut == null ? await obMonth(code, mk) : await obMonthCut(code, mk, cut);
            subs += o.subs; rev += o.rev; exists = exists || o.exists;
          }
          return { subs, rev, exists };
        };
        const prevCutoff = !isCurrentPeriod ? null : ky === "thang"
          ? { thang: prevMonths[0], ngay: nowD }
          : { thang: (nam - 1) + "-" + String(curMo).padStart(2, "0"), ngay: nowD };
        const thMonth = async (code, mk) => {
          const cfg = MOB_SRC[code];
          const out = { called: 0, total: 0, conn: 0, num: null, exists: false };
          const table = monthTableName(cfg.th, mk);
          if (!table || !(await tableExists(table))) return out;
          out.exists = true;
          const r = await env.DB.prepare('SELECT COALESCE(SUM("' + cfg.called + '"), 0) AS called, COALESCE(SUM("' + cfg.total + '"), 0) AS total, COALESCE(SUM("' + cfg.conn + '"), 0) AS conn FROM "' + table + '"').first();
          out.called = Number(r?.called) || 0;
          out.total = Number(r?.total) || 0;
          out.conn = Number(r?.conn) || 0;
          // Tu so cua ty le gia han/ban goi (06/12/2026): SUM cot so luong tren
          // bang TH. Bang cu thieu cot nay thi de null (khong tinh duoc ty le)
          // thay vi lam hong ca endpoint.
          const thCols = (await env.DB.prepare('PRAGMA table_info("' + table + '")').all()).results || [];
          if (thCols.some((c) => c.name === cfg.num)) {
            const rn = await env.DB.prepare('SELECT COALESCE(SUM("' + cfg.num + '"), 0) AS num FROM "' + table + '"').first();
            out.num = Number(rn?.num) || 0;
          }
          return out;
        };
        const ipccMonth = async (mk) => {
          const out = { CKN: { calls: 0, total: 0 }, CKD: { calls: 0, total: 0 }, BG: { calls: 0, total: 0 }, HVC: { calls: 0, total: 0 }, exists: false, unmatched: [] };
          const table = monthTableName("IPCC", mk);
          if (!table || !(await tableExists(table))) return out;
          out.exists = true;
          const rows = (await env.DB.prepare('SELECT chuong_trinh_ob AS ct, COALESCE(SUM(tong_cuoc_goi_ra), 0) AS calls, COALESCE(SUM(tong_tb_can_thuc_hien), 0) AS total FROM "' + table + '" GROUP BY chuong_trinh_ob').all()).results || [];
          for (const r of rows) {
            // Chuan hoa khoang trang (gom NBSP) truoc khi nhan dien ten chuong trinh
            const n = normProg(r.ct).replace(/\s+/g, " ").trim();
            let code = null;
            if (n.includes("hvc")) code = "HVC";
            else if (n.includes("ckn")) code = "CKN";
            else if (n.includes("ckd")) code = "CKD";
            else if (n.includes("bg") || n.includes("ban goi") || n.includes("bangoi") || n.includes("ban hang")) code = "BG"; // "Bangoi" viet lien, VD "Chiến dịch OB Bangoi_QNH" (14/11)
            if (!code) {
              const raw = r.ct == null ? "" : String(r.ct).trim();
              if (raw !== "" && !out.unmatched.includes(raw)) out.unmatched.push(raw);
              continue;
            }
            out[code].calls += Number(r.calls) || 0;
            out[code].total += Number(r.total) || 0;
          }
          return out;
        };
        // Thang cung ky nam truoc (ky=thang: T-12; ky=nam: nam truoc = prevMonths)
        let yoyMonths = prevMonths;
        if (ky === "thang") yoyMonths = [(Number(thang.slice(0, 4)) - 1) + "-" + thang.slice(5, 7)];
        const programs = [];
        let totSubs = 0, totRev = 0, totPrevRev = 0, totYoyRev = 0, hasOb = false;
        for (const p of PROGS) {
          const cur = await obSum(p.code, curMonths);
          const prev = await prevSum(p.code);
          const yoy = await obSum(p.code, yoyMonths);
          const planRev = planSum(curMonths, p.code, "doanh_thu");
          const planSubs = planSum(curMonths, p.code, "thue_bao");
          totSubs += cur.subs; totRev += cur.rev; totPrevRev += prev.rev; totYoyRev += yoy.rev;
          hasOb = hasOb || cur.exists;
          programs.push({ code: p.code, name: p.name, subs: cur.subs, revenue: cur.rev, plan_rev: planRev, plan_subs: planSubs, pct_plan_rev: pct(cur.rev, planRev), pct_plan_subs: pct(cur.subs, planSubs), rev_prev: prev.rev, rev_yoy_pct: pct(cur.rev - yoy.rev, yoy.rev), subs_prev: prev.subs });
        }
        const totalPlanRev = programs.reduce((a, p) => a + p.plan_rev, 0);
        const totalPlanSubs = programs.reduce((a, p) => a + p.plan_subs, 0);
        const trend = [];
        for (const mk of trendMonths) {
          let subs = 0, revenue = 0;
          for (const p of PROGS) { const o = await obMonth(p.code, mk); subs += o.subs; revenue += o.rev; }
          trend.push({
            month: mk, subs, revenue,
            plan_rev: PROGS.reduce((a, p) => a + planGet(mk, p.code, "doanh_thu"), 0),
            plan_subs: PROGS.reduce((a, p) => a + planGet(mk, p.code, "thue_bao"), 0),
          });
        }
        // Bo chi so tien trinh OB (ky hien tai)
        let obCalled = 0, obTotal = 0, connTotal = 0, hasTh = false;
        const obSuccess = {}, convRate = {}, convDetail = {};
        for (const p of PROGS) {
          let called = 0, total = 0, conn = 0, num = 0, hasNum = false;
          for (const mk of curMonths) {
            const t = await thMonth(p.code, mk);
            if (t.exists) hasTh = true;
            called += t.called; total += t.total; conn += t.conn;
            if (t.num != null) { num += t.num; hasNum = true; }
          }
          obCalled += called; obTotal += total; connTotal += conn;
          obSuccess[p.code] = called > 0 ? Math.round((conn / called) * 1000) / 10 : null;
          // Ty le gia han/ban goi (06/12/2026): tu so/mau so cong don theo thang
          // roi moi chia — CKN/CKD: sl_tb_gia_han_dk_goi / sl_tb_ket_noi_tc;
          // BG: sl_tb_dang_ky_goi / sl_tb_ket_noi_tc (bang THBG khong co cot
          // sl_tb_gia_han_dk_goi — sua 07/12/2026, truoc do cot BG hien "—");
          // HVC: tong_sl_tb_dk_gh / tong_sl_tb_ket_noi_tc (bang THHVC).
          // Ky nam cung cong don nhu vay, khong binh quan cac ty le thang.
          convRate[p.code] = hasNum && conn > 0 ? pct(num, conn) : null;
          convDetail[p.code] = hasNum && conn > 0 ? { num, den: conn } : null;
        }
        const obCoverage = obTotal > 0 ? Math.round((obCalled / obTotal) * 1000) / 10 : null;
        const obSuccessTotal = obCalled > 0 ? Math.round((connTotal / obCalled) * 1000) / 10 : null;
        // Binh quan so lan goi / thue bao (IPCC), tach 4 chuong trinh
        let hasIpcc = false, totalCalls = 0, totalIpccTb = 0;
        const ipccAgg = { CKN: { calls: 0, total: 0 }, CKD: { calls: 0, total: 0 }, BG: { calls: 0, total: 0 }, HVC: { calls: 0, total: 0 } };
        const ipccUnmatched = [];
        for (const mk of curMonths) {
          const ip = await ipccMonth(mk);
          if (ip.exists) hasIpcc = true;
          for (const u of (ip.unmatched || [])) if (!ipccUnmatched.includes(u)) ipccUnmatched.push(u);
          for (const code of ["CKN", "CKD", "BG", "HVC"]) { ipccAgg[code].calls += ip[code].calls; ipccAgg[code].total += ip[code].total; }
        }
        let avgCalls = null, avgCallsTotal = null;
        if (hasIpcc) {
          avgCalls = {};
          for (const code of ["CKN", "CKD", "BG", "HVC"]) {
            const a = ipccAgg[code];
            avgCalls[code] = a.total > 0 ? Math.round((a.calls / a.total) * 100) / 100 : null;
            totalCalls += a.calls; totalIpccTb += a.total;
          }
          avgCallsTotal = totalIpccTb > 0 ? Math.round((totalCalls / totalIpccTb) * 100) / 100 : null;
        }
        const hasData = hasOb || hasTh || hasIpcc;
        let dataNote = "";
        if (!hasData) {
          dataNote = "Chưa có nguồn dữ liệu OB — khung Dashboard đã sẵn sàng, anh import dữ liệu ở mục Quản lý dữ liệu đầu vào → Import dữ liệu TTCSKH.";
        } else {
          const missing = [];
          if (!hasOb) missing.push("dữ liệu KQTH OB chi tiết (doanh thu/thuê bao các chương trình đang bằng 0)");
          if (!hasTh) missing.push("Tổng hợp Autocall (các chỉ số tiến trình OB chưa tính được)");
          if (!hasIpcc) missing.push("IPCC (Bình quân số lần gọi chưa tính được)");
          if (missing.length) dataNote = "Đã có một phần dữ liệu; chưa có " + missing.join("; ") + ".";
          if (ipccUnmatched.length) dataNote += (dataNote ? " " : "") + "IPCC có chương trình chưa nhận diện được (" + ipccUnmatched.map((x) => "'" + x + "'").join(", ") + ") — Bình quân số lần gọi của chương trình này chưa tính được, anh kiểm tra lại tên chương trình trong file IPCC nhé!";
        }
        const yearRev = ky === "nam" ? totRev : trend.reduce((a, t) => a + t.revenue, 0);
        const yearPrevRev = ky === "nam" ? totPrevRev : 0;
        // ---- Diem tin ca nhan: tong hop theo ma_hrm (14/11) ----
        // Ten dien thoai vien lay tu bang CBCNV cua dung thang do
        // (cbcnv_MMYYYY: ma_hrm -> ho_ten); ma HRM khong co trong CBCNV thi
        // hien chinh ma HRM. Dong OB khong co ma_hrm thi khong gan cho ai.
        const cbcnvByMonth = {};
        for (const mk of curMonths) {
          const table = monthTableName("cbcnv", mk);
          const map = new Map();
          if (table && (await tableExists(table))) {
            const rows = (await env.DB.prepare('SELECT ma_hrm, ho_ten FROM "' + table + '" WHERE ma_hrm IS NOT NULL AND TRIM(ma_hrm) <> \'\'').all()).results || [];
            for (const r of rows) {
              const k = String(r.ma_hrm).trim().toUpperCase();
              if (!map.has(k)) map.set(k, String(r.ho_ten || "").trim() || String(r.ma_hrm).trim());
            }
          }
          cbcnvByMonth[mk] = map;
        }
        const opName = (code, mk) => {
          const k = String(code || "").trim().toUpperCase();
          return (cbcnvByMonth[mk] && cbcnvByMonth[mk].get(k)) || String(code || "").trim();
        };
        const FORMS = ["Gia hạn", "Bán gói", "Nâng gói/Nâng chu kỳ"];
        const progAgg = new Map(); // CODE|HRM -> { name, subs, revenue }
        const formAgg = new Map(); // HINH THUC|HRM -> { name, subs, revenue }
        const addAgg = (map, key, code, mk, subs, rev) => {
          const name = opName(code, mk);
          const cur = map.get(key);
          if (cur) {
            // Uu tien ten that hon ma HRM (khi thang khac co ten trong CBCNV)
            if (cur.name.toUpperCase() === String(code).trim().toUpperCase() && name.toUpperCase() !== String(code).trim().toUpperCase()) cur.name = name;
            cur.subs += subs; cur.revenue += rev;
          } else {
            map.set(key, { name, subs, revenue: rev });
          }
        };
        for (const mk of curMonths) {
          for (const p of PROGS) {
            const cfg = MOB_SRC[p.code];
            const table = monthTableName(cfg.ob, mk);
            if (!table || !(await tableExists(table))) continue;
            // 1. Theo chuong trinh: SUM(DT)/1,1 + COUNT(TB) theo ma_hrm
            const rows = (await env.DB.prepare('SELECT ma_hrm, COUNT(so_thue_bao) AS subs, COALESCE(SUM("' + cfg.rev + '"), 0) AS rev FROM "' + table + '" GROUP BY ma_hrm').all()).results || [];
            for (const r of rows) {
              const code = String(r.ma_hrm == null ? "" : r.ma_hrm).trim();
              if (!code) continue;
              const rev = Math.round((Number(r.rev) || 0) / 1.1);
              addAgg(progAgg, p.code + "|" + code.toUpperCase(), code, mk, Number(r.subs) || 0, rev);
              // 2. Ban goi: toan bo OBBG tinh vao hinh thuc Ban goi
              if (p.code === "BG") addAgg(formAgg, "Bán gói|" + code.toUpperCase(), code, mk, Number(r.subs) || 0, rev);
            }
            // 2. Theo hinh thuc — chi OBCKN/OBCKD/OBHVC co doanh_thu_goi_truoc_gh
            if (p.code !== "BG") {
              // HVC: TB "Ban goi tap khong goi" da tinh vao hinh thuc Ban goi (duoi),
              // nen loai khoi Gia han/Nang goi de khong cong trung (loi lech anh bao 15/11:
              // tong theo hinh thuc cao hon tong theo CT dung bang DT cua cac TB nay).
              const hvcExcl = p.code === "HVC" ? " AND COALESCE(LOWER(TRIM(ten_chuong_trinh)), '') <> 'bán gói tập không gói'" : "";
              // Gia han: DT truoc >= DT sau HOAC DT truoc = 0
              // (15/11 anh chot: TB gia han ma DT giam — goi moi re hon goi cu —
              // van tinh vao Gia han, vi ho da gia han, chi la goi re di)
              const gh = (await env.DB.prepare('SELECT ma_hrm, COUNT(so_thue_bao) AS subs, COALESCE(SUM("' + cfg.rev + '"), 0) AS rev FROM "' + table + '" WHERE (COALESCE(doanh_thu_goi_truoc_gh, 0) = 0 OR COALESCE(doanh_thu_goi_truoc_gh, 0) >= COALESCE("' + cfg.rev + '", 0))' + hvcExcl + ' GROUP BY ma_hrm').all()).results || [];
              for (const r of gh) {
                const code = String(r.ma_hrm == null ? "" : r.ma_hrm).trim();
                if (!code) continue;
                addAgg(formAgg, "Gia hạn|" + code.toUpperCase(), code, mk, Number(r.subs) || 0, Math.round((Number(r.rev) || 0) / 1.1));
              }
              // Nang goi/nang chu ky: DT truoc < DT sau VA DT truoc != 0
              // (DT truoc = 0 da tinh vao Gia han theo dinh nghia cua anh, nen
              // loai ra day de 3 hinh thuc khong cong trung nhau)
              const ng = (await env.DB.prepare('SELECT ma_hrm, COUNT(so_thue_bao) AS subs, COALESCE(SUM("' + cfg.rev + '"), 0) AS rev FROM "' + table + '" WHERE COALESCE(doanh_thu_goi_truoc_gh, 0) <> 0 AND COALESCE(doanh_thu_goi_truoc_gh, 0) < COALESCE("' + cfg.rev + '", 0)' + hvcExcl + ' GROUP BY ma_hrm').all()).results || [];
              for (const r of ng) {
                const code = String(r.ma_hrm == null ? "" : r.ma_hrm).trim();
                if (!code) continue;
                addAgg(formAgg, "Nâng gói/Nâng chu kỳ|" + code.toUpperCase(), code, mk, Number(r.subs) || 0, Math.round((Number(r.rev) || 0) / 1.1));
              }
              // Ban goi (phan OBHVC): chi TB co ten_chuong_trinh "Bán gói tập không gói"
              if (p.code === "HVC") {
                const bg = (await env.DB.prepare('SELECT ma_hrm, COUNT(so_thue_bao) AS subs, COALESCE(SUM("doanh_thu_dk_gh"), 0) AS rev FROM "' + table + '" WHERE LOWER(TRIM(ten_chuong_trinh)) = \'bán gói tập không gói\' GROUP BY ma_hrm').all()).results || [];
                for (const r of bg) {
                  const code = String(r.ma_hrm == null ? "" : r.ma_hrm).trim();
                  if (!code) continue;
                  addAgg(formAgg, "Bán gói|" + code.toUpperCase(), code, mk, Number(r.subs) || 0, Math.round((Number(r.rev) || 0) / 1.1));
                }
              }
            }
          }
        }
        // Gop ke hoach ca nhan: doi_tuong co the la ten hoac ma HRM
        const planByKey = new Map(); // norm(doi_tuong) -> { CODE -> {pr, ps} }
        for (const dt of [...personSet]) {
          const k = normProg(dt);
          if (!planByKey.has(k)) planByKey.set(k, {});
          for (const p of PROGS) {
            const pr = personPlan[dt + "|" + p.code + "|doanh_thu"] || 0;
            const ps = personPlan[dt + "|" + p.code + "|thue_bao"] || 0;
            if (pr || ps) planByKey.get(k)[p.code] = { pr, ps };
          }
        }
        let byProgram = [];
        const matchedPlanKeys = new Set();
        for (const [key, v] of progAgg) {
          const [code, hrm] = key.split("|");
          let plan = null;
          for (const k of [normProg(hrm), normProg(v.name)]) {
            const pk = planByKey.get(k);
            if (pk && pk[code]) { plan = pk[code]; matchedPlanKeys.add(k + "|" + code); break; }
          }
          const pr = plan?.pr || 0, ps = plan?.ps || 0;
          byProgram.push({ dien_thoai_vien: v.name, ma_hrm: hrm, chuong_trinh: code, subs: v.subs, revenue: v.revenue, plan_rev: pr, plan_subs: ps, pct_plan_rev: pct(v.revenue, pr), pct_plan_subs: pct(v.subs, ps) });
        }
        // KH da giao nhung chua co so lieu thuc hien
        for (const dt of [...personSet]) {
          for (const p of PROGS) {
            const pr = personPlan[dt + "|" + p.code + "|doanh_thu"] || 0;
            const ps = personPlan[dt + "|" + p.code + "|thue_bao"] || 0;
            if (!pr && !ps) continue;
            if (matchedPlanKeys.has(normProg(dt) + "|" + p.code)) continue;
            byProgram.push({ dien_thoai_vien: dt, ma_hrm: "", chuong_trinh: p.code, subs: 0, revenue: 0, plan_rev: pr, plan_subs: ps, pct_plan_rev: pct(0, pr), pct_plan_subs: pct(0, ps) });
          }
        }
        byProgram.sort((a, b) => (a.dien_thoai_vien || "").localeCompare(b.dien_thoai_vien || "", "vi") || a.chuong_trinh.localeCompare(b.chuong_trinh));
        let byForm = [];
        for (const [key, v] of formAgg) {
          const [form, hrm] = key.split("|");
          byForm.push({ dien_thoai_vien: v.name, ma_hrm: hrm, hinh_thuc: form, subs: v.subs, revenue: v.revenue });
        }
        byForm.sort((a, b) => (a.dien_thoai_vien || "").localeCompare(b.dien_thoai_vien || "", "vi") || FORMS.indexOf(a.hinh_thuc) - FORMS.indexOf(b.hinh_thuc));
        // Phan quyen ca nhan (14/11): admin/subadmin + lanh dao don vi (role
        // leader hoac chuc_danh "Lãnh đạo đơn vị") xem het; nhan vien khac chi
        // xem so lieu cua minh (khop ma HRM, neu tai khoan khong co ma HRM thi
        // khop theo ten). Phan tap the o tren thi moi nguoi co module deu xem.
        // (Khi lam bang chat luong cuoc goi thi ap dung loc tuong tu.)
        const isPriv = me.role === "admin" || me.role === "subadmin";
        const isTLeader = me.role === "leader" || normProg(me.chuc_danh) === "lanh dao don vi";
        let indivScope = "all";
        if (!isPriv && !isTLeader) {
          indivScope = "self";
          const myCode = String(me.ma_hrm || "").trim().toUpperCase();
          const myName = normProg(me.ho_ten || "");
          const mine = (r) => (myCode && String(r.ma_hrm || "").trim().toUpperCase() === myCode) || (myName && normProg(r.dien_thoai_vien) === myName);
          byProgram = byProgram.filter(mine);
          byForm = byForm.filter(mine);
        }

        return json({
          ok: true, ky, period_label: periodLabel, has_data: hasData,
          data_note: dataNote,
          sources: { ob: hasOb, th: hasTh, ipcc: hasIpcc },
          team: {
            programs, prev_cutoff: prevCutoff,
            total: { subs: totSubs, revenue: totRev, plan_rev: totalPlanRev, plan_subs: totalPlanSubs, pct_plan_rev: pct(totRev, totalPlanRev), rev_prev: totPrevRev, rev_yoy_pct: pct(totRev - totYoyRev, totYoyRev) },
            trend,
            year: { revenue: yearRev, prev_revenue: yearPrevRev, yoy_pct: ky === "nam" ? pct(yearRev - yearPrevRev, yearPrevRev) : null },
            progress: {
              ob_coverage: obCoverage, ob_total: obTotal, ob_called: obCalled,
              conv_rate: convRate, conv_detail: convDetail,
              ob_success: obSuccess,
              ob_success_total: obSuccessTotal, avg_calls: avgCalls, avg_calls_total: avgCallsTotal, total_calls: totalCalls, ipcc_unmatched: ipccUnmatched,
            },
          },
          individual: { by_program: byProgram, by_form: byForm, quality: [], scope: indivScope },
          plans: { has_plan: planRows.length + personRows.length > 0, team_plans: planRows.length, person_plans: personRows.length },
        });
      }
      // Dashboard ban hang kieu dieu hanh (moi):
      // - Tu dong tong hop TAT CA loai du lieu ban hang (doanh thu / san luong), khong can chon.
      // - Loai bo cung cac giao dich co ket qua "Dang ky khong thanh cong".
      // - Ky danh gia: theo thang (ky=thang) hoac theo nam (ky=nam).
      // - PSSL = diem ban co phat sinh san luong trong ky: co phat trien moi
      //   thue bao (dong san luong TNTTTB tinh duoc) HOAC co doanh thu ban
      //   goi > 0d (dong SMCS). Dong chi xuat hien trong bang ma khong sinh
      //   ra thue bao nao va doanh thu 0d thi KHONG tinh PSSL.
      if (path === "/api/sales-overview" && method === "GET") {
        if (!hasModule(me, "salesdash")) return err("Tai khoan khong co quyen xem Dashboard ban hang", 403);
        const types = await getDataTypes(env);
        const stypes = types.filter((x) => {
          if (x.sales_kind === "san_luong") return x.sales_unit_col && x.sales_eload_col;
          return (x.sales_kind === "doanh_thu" || !x.sales_kind) && x.sales_unit_col && x.sales_eload_col && x.sales_price_col;
        });
        if (!stypes.length) return err("Chua co loai du lieu nao duoc khai bao dung cho Dashboard ban hang. Vao Quan ly du lieu dau vao > Quan ly loai du lieu de thiet lap.", 422);
        const ky = url.searchParams.get("ky") === "nam" ? "nam" : "thang";
        const nowS = saigonNow();
        let thang = String(url.searchParams.get("thang") || "").trim();
        if (!/^\d{4}-\d{2}$/.test(thang)) thang = nowS.slice(0, 7);
        let nam = parseInt(url.searchParams.get("nam"), 10);
        if (!nam || nam < 2000 || nam > 2100) nam = Number(nowS.slice(0, 4));
        const months = [];
        let curMonths, prevMonths, c2Months, cmp1_label, cmp2_label, trendMonths, periodLabel;
        if (ky === "nam") {
          for (let m = 1; m <= 12; m++) months.push((nam - 1) + "-" + String(m).padStart(2, "0"));
          for (let m = 1; m <= 12; m++) months.push(nam + "-" + String(m).padStart(2, "0"));
          curMonths = months.slice(12); prevMonths = months.slice(0, 12); c2Months = [];
          cmp1_label = "vs năm " + (nam - 1); cmp2_label = null;
          trendMonths = curMonths; periodLabel = "năm " + nam;
        } else {
          let y = Number(thang.slice(0, 4)), m = Number(thang.slice(5, 7));
          for (let i = 13; i >= 0; i--) { let mm = m - i, yy = y; while (mm <= 0) { mm += 12; yy--; } months.push(yy + "-" + String(mm).padStart(2, "0")); }
          const T = months[13];
          curMonths = [T]; prevMonths = [months[12]]; c2Months = [months[1]];
          cmp1_label = "vs tháng trước"; cmp2_label = "vs cùng kỳ năm trước";
          trendMonths = months.slice(2); periodLabel = "tháng " + Number(T.slice(5, 7)) + "/" + T.slice(0, 4);
        }
        const monthSet = new Set(months);
        const normE = (s) => String(s == null ? "" : s).trim().toUpperCase().replace(/\s+/g, "");
        const posRows = (await env.DB.prepare(
          "SELECT u.id, u.ho_ten, u.ten_nhan_vien, u.ma_kenh, u.so_eload, u.don_vi_id, u.loai_kenh, u.mien_cham_soc, d.ten_don_vi AS don_vi_ten " +
          "FROM nguoi_dung u LEFT JOIN don_vi d ON d.id = u.don_vi_id " +
          "WHERE u.role = 'user' AND u.so_eload IS NOT NULL AND TRIM(u.so_eload) != ''"
        ).all()).results || [];
        const posByEload = {};
        for (const pr2 of posRows) { const e = normE(pr2.so_eload); if (e && !posByEload[e]) posByEload[e] = pr2; }
        // Fallback khop theo ma kenh (khi so Eload khong khop): lay bang
        // kenh_ban cua thang hien tai trong ky.
        const posByCode = await buildPosCodeMap(env, posByEload, normE, curMonths[0] || null);
        const normU = (s) => String(s == null ? "" : s).trim().toLowerCase()
          .normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d")
          .replace(/[–—−‐‒]/g, "-").replace(/\s+/g, " ").replace(/\s*-\s*/g, "-");
        const allUnits = (await env.DB.prepare("SELECT id, ten_don_vi FROM don_vi").all()).results || [];
        const unitNameToId = {};
        for (const u of allUnits) unitNameToId[normU(u.ten_don_vi)] = u.id;
        let scopeUnitIds = null; // null = toan tinh (admin/subadmin)
        let scopeNames = null;
        const leaderScoped = isLeaderLike && me.don_vi_id;
        if (leaderScoped) {
          const urs = (await env.DB.prepare(unitSubtreeCTE() + " SELECT d.id, d.ten_don_vi FROM don_vi d WHERE d.id IN (SELECT id FROM subtree)").bind(me.don_vi_id).all()).results || [];
          scopeUnitIds = urs.map((u) => u.id);
          scopeNames = new Set(urs.map((u) => normU(u.ten_don_vi)));
        } else if (!isPrivileged) {
          scopeUnitIds = me.don_vi_id ? [me.don_vi_id] : [];
        }
        const ownOnly = !isPrivileged && !leaderScoped;
        const meEload = normE(me.so_eload || "");
        const fStList = url.searchParams.getAll("loai_tb").map((s) => String(s || "").trim());
        const isDuqPos = (p) => normLoaiKenh(p.loai_kenh) === "DUQ";
        // Quy mo kenh DUQ theo pham vi
        let scaleDuq = 0;
        const duqPosIds = [];
        for (const e in posByEload) {
          const p = posByEload[e];
          if (!isDuqPos(p)) continue;
          if (scopeUnitIds !== null && !scopeUnitIds.includes(p.don_vi_id)) continue;
          if (ownOnly && e !== meEload) continue;
          scaleDuq++;
          duqPosIds.push(p.id);
        }
        const newMonthAgg = () => ({ subs: 0, revenue: 0, pssl: new Set(), units: {}, pos: {} });
        const perMonth = {};
        const stSet = new Set();
        let hasSubtypeCol = false;
        let hasSubsSrc = false, hasRevSrc = false;
        for (const t of stypes) {
          const needPrice = t.sales_kind !== "san_luong";
          // Quy tac tong hop: thue bao PTM chi tu loai "san_luong"; doanh thu
          // tu loai "doanh_thu" (va loai chua phan kind co cot gia) — va tu
          // 11/11/2026 them doanh thu tu loai "san_luong" (TNTTTB) cong vao
          // doanh thu chung cua diem ban. Tu 22/12/2026 doanh thu TNTTTB
          // mau 47 cot = (tien_hoa_mang + tien_goi) / 1,1 (bo tien_sim);
          // bang cu mau 15 cot van cot gia / 1,1 (salesRevenueOf).
          const isSubsSrc = t.sales_kind === "san_luong";
          const isRevSrc = !isSubsSrc;
          // Loai san_luong la nguon doanh thu khi co cot gia hoac la TNTTTB.
          const isSubsRevSrc = isSubsSrc && salesTypeHasRevenue(t);
          if (isSubsSrc) hasSubsSrc = true; else hasRevSrc = true;
          if (isSubsRevSrc) hasRevSrc = true;
          const needCols = [t.sales_unit_col, t.sales_eload_col];
          // Cot gia chi bat buoc voi loai doanh thu; voi loai san_luong no la
          // tuy chon — bang nao thieu cot gia van dem thue bao binh thuong.
          if (t.sales_price_col && needPrice) needCols.push(t.sales_price_col);
          // sales_kenh_col KHONG dua vao needCols: no chi phuc vu fallback
          // khop theo ma kenh; bang nao thieu cot do van tong hop binh thuong
          // theo Eload (fallback chi ap dung khi bang co cot).
          if (t.sales_qty_col) needCols.push(t.sales_qty_col);
          if (t.sales_result_col) needCols.push(t.sales_result_col);
          if (t.sales_subtype_col) { needCols.push(t.sales_subtype_col); hasSubtypeCol = true; }
          const tables = await listMonthlyTables(env, t.prefix);
          for (const tbl of tables) {
            const mk = tableMonthKey(tbl);
            if (!mk || !monthSet.has(mk)) continue;
            const cols = (await env.DB.prepare("PRAGMA table_info(" + tbl + ")").all()).results || [];
            const cn = new Set(cols.map((c) => c.name));
            if (!needCols.every((c) => cn.has(c))) continue;
            // Quy tac TNTTTB: tim cot loai_don / vai_tro (khong phan biet hoa/thuong)
            let loaiDonCol = null, vaiTroCol = null;
            if (isSubsSrc) {
              for (const c of cn) {
                const cl = String(c).toLowerCase();
                if (cl === "loai_don") loaiDonCol = c;
                else if (cl === "vai_tro" || cl === "vaitro") vaiTroCol = c;
              }
            }
            const rows = (await env.DB.prepare("SELECT * FROM " + tbl).all()).results || [];
            for (const r of rows) {
              let e = normE(r[t.sales_eload_col]);
              let pos = posByEload[e];
              // Fallback khop theo ma kenh khi so Eload khong khop (VD file
              // TNTTTB ghi sdt_kenh_ban khac so_eload cua tai khoan). Cot ma
              // kenh lay tu cau hinh sales_kenh_col; chi dung khi bang co cot
              // do. Eload van uu tien truoc.
              if (!pos && t.sales_kenh_col && cn.has(t.sales_kenh_col)) {
                const code = normE(r[t.sales_kenh_col]);
                if (code) {
                  pos = posByCode[code];
                  if (pos) e = normE(pos.so_eload);
                }
              }
              if (!pos) continue;
              const rawU = String(r[t.sales_unit_col] == null ? "" : r[t.sales_unit_col]).trim();
              const nu = normU(rawU);
              if (scopeNames && !scopeNames.has(nu)) continue;
              if (ownOnly && e !== meEload) continue;
              const kq = t.sales_result_col ? String(r[t.sales_result_col] == null ? "" : r[t.sales_result_col]).trim() : "";
              // Loai bo cung giao dich "Dang ky khong thanh cong"
              if (kq && kq.toLowerCase() === "đăng ký không thành công") continue;
              const st = t.sales_subtype_col ? String(r[t.sales_subtype_col] == null ? "" : r[t.sales_subtype_col]).trim() : "";
              if (t.sales_subtype_col) stSet.add(st || "(Trống)");
              if (fStList.length && !fStList.includes(st)) continue;
              // Quy tac bang TNTTTB: chi dem san luong khi loai_don khong null/rong
              // (chi ap dung khi bang co cot loai_don).
              if (isSubsSrc && loaiDonCol) {
                const ld = r[loaiDonCol];
                if (ld == null || String(ld).trim() === "") continue;
              }
              // Quy tac TNTTTB: chi dem san luong khi Vai tro = DUQ; dong vai
              // tro khac khong sinh san luong thi cung khong tinh PSSL.
              let isDuqRow = true;
              if (isSubsSrc && vaiTroCol) isDuqRow = normLoaiKenh(r[vaiTroCol]) === "DUQ";
              let qty = t.sales_qty_col ? toNumber(r[t.sales_qty_col]) : 0;
              if (!qty || qty <= 0) qty = 1;
              const subAdd = isSubsSrc && isDuqRow ? qty : 0;
              // Doanh thu tu loai san_luong (TNTTTB) chi tinh khi dong hop
              // le nhu thue bao (loai_don day du, Vai tro DUQ) va bang co
              // cot tinh doanh thu (2 cot tien moi, hoac cot gia o bang
              // cu); map theo Eload truoc roi fallback ma kenh nhu tren
              // (da doi e/pos o dau vong lap).
              const revOf = salesRevenueOf(t, r, cn, qty);
              const revAdd = ((isRevSrc && needPrice) || (isSubsRevSrc && isDuqRow)) && revOf !== null ? revOf : 0;
              // PSSL chi khi dong nay thuc su sinh ra san luong: co thue bao
              // moi (subAdd > 0) hoac co doanh thu > 0d (revAdd > 0).
              const hasPssl = subAdd > 0 || revAdd > 0;
              const pm = perMonth[mk] || (perMonth[mk] = newMonthAgg());
              pm.subs += subAdd; pm.revenue += revAdd; if (hasPssl) pm.pssl.add(e);
              const u = pm.units[nu] || (pm.units[nu] = { name: rawU || "(Chưa xác định)", subs: 0, revenue: 0, pssl: new Set() });
              u.subs += subAdd; u.revenue += revAdd; if (hasPssl) u.pssl.add(e);
              const pp = pm.pos[e] || (pm.pos[e] = { subs: 0, revenue: 0 });
              pp.subs += subAdd; pp.revenue += revAdd;
            }
          }
        }
        const aggMonths = (mks) => {
          const a = newMonthAgg();
          for (const mk of mks) {
            const pm = perMonth[mk]; if (!pm) continue;
            a.subs += pm.subs; a.revenue += pm.revenue;
            for (const e of pm.pssl) a.pssl.add(e);
            for (const nu in pm.units) {
              const s = pm.units[nu];
              const u = a.units[nu] || (a.units[nu] = { name: s.name, subs: 0, revenue: 0, pssl: new Set() });
              u.subs += s.subs; u.revenue += s.revenue;
              for (const e of s.pssl) u.pssl.add(e);
            }
            for (const e in pm.pos) {
              const s = pm.pos[e];
              const pp = a.pos[e] || (a.pos[e] = { subs: 0, revenue: 0 });
              pp.subs += s.subs; pp.revenue += s.revenue;
            }
          }
          return a;
        };
        const cur = aggMonths(curMonths), prev = aggMonths(prevMonths), c2 = aggMonths(c2Months);
        const pct = (a, b) => b > 0 ? Math.round((a - b) / b * 1000) / 10 : null;
        // Ke hoach
        await ensureKeHoach(env);
        const planRows = ((await env.DB.prepare("SELECT thang, don_vi_id, loai, so_luong FROM ke_hoach").all()).results || []);
        const planSum = (mks, loai) => {
          let total = 0, hasUnit = false;
          for (const mk of mks) {
            const rows = planRows.filter((r) => r.thang === mk && r.loai === loai);
            const urows = rows.filter((r) => r.don_vi_id !== 0 && (scopeUnitIds === null || scopeUnitIds.includes(r.don_vi_id)));
            if (urows.length) { hasUnit = true; total += urows.reduce((a, r) => a + (Number(r.so_luong) || 0), 0); }
          }
          if (!hasUnit && scopeUnitIds === null) {
            for (const mk of mks) {
              const g = planRows.find((r) => r.thang === mk && r.loai === loai && r.don_vi_id === 0);
              if (g) total += Number(g.so_luong) || 0;
            }
          }
          return total;
        };
        const unitPlan = (nu, mks, loai) => {
          const uid = unitNameToId[nu];
          if (!uid) return 0;
          let s = 0;
          for (const mk of mks) {
            const r = planRows.find((x) => x.thang === mk && x.loai === loai && x.don_vi_id === uid);
            if (r) s += Number(r.so_luong) || 0;
          }
          return s;
        };
        const khPssl = planSum(curMonths, "pssl"), khSubs = planSum(curMonths, "subs"), khRev = planSum(curMonths, "revenue");
        const psslCount = cur.pssl.size, psslPrev = prev.pssl.size;
        const psslDuq = [...cur.pssl].filter((e) => { const p = posByEload[e]; return p && isDuqPos(p); }).length;
        const psslDuqPrev = [...prev.pssl].filter((e) => { const p = posByEload[e]; return p && isDuqPos(p); }).length;
        const tyleDuq = scaleDuq > 0 ? Math.round(psslDuq / scaleDuq * 1000) / 10 : null;
        const tyleDuqPrev = scaleDuq > 0 ? Math.round(psslDuqPrev / scaleDuq * 1000) / 10 : null;
        const psslDuqC2 = [...c2.pssl].filter((e) => { const p = posByEload[e]; return p && isDuqPos(p); }).length;
        const tyleDuqC2 = scaleDuq > 0 ? Math.round(psslDuqC2 / scaleDuq * 1000) / 10 : null;
        // DUQ phat trien moi theo doi chieu bang kenh_ban (05/12/2026, anh
        // Tuan): lay bang kenh_ban cua thang dang xem (ky=thang) hoac bang
        // cuoi cung cua nam (ky=nam), map voi bang thang truoc (ky=thang) /
        // bang cuoi cung cua nam truoc (ky=nam): diem DUQ co trong bang nay
        // nhung khong co trong bang truoc thi dem la phat trien moi.
        // KHONG dung ngay_khai_bao nua — don vi nhap lai/sua lai la doi ngay
        // khai bao, diem cu bi nham thanh diem moi. Nhan dang diem qua 1
        // trong 3 ma (id_hrm / ma_kenh / iddaily, chuan hoa nhu he sync):
        // trung bat ky ma nao thi coi la da ton tai. Bang truoc lay TAT CA
        // dong (moi loai): diem doi loai DBL -> DUQ khong phai diem moi.
        // Ky truoc dem tuong tu (bang T-1 so voi bang T-2). Thieu bang
        // truoc thi count=null, giao dien hien "—" + ly do.
        let duqNew = { table: null, has_table: false, prev_table: null, has_prev_table: false, count: null, count_prev: null, by_unit: [] };
        // Nhan dien thuong hieu (01/12/2026): dem DUQ co hinh anh theo cot
        // "diem_ban_co_hinh_anh" tren bang kenh_ban cua thang dang xem. Bang cu
        // chua co cot nay thi has_column=false, ty le hien "—".
        let brand = { table: null, has_table: false, has_column: false, duq_total: 0, duq_with_image: 0, ty_le: null };
        try {
          const lastKbTable = async (year) => {
            for (let mm = 12; mm >= 1; mm--) {
              const t = await monthTableExists(env, KENH_BAN_PREFIX, year + "-" + String(mm).padStart(2, "0"));
              if (t) return t;
            }
            return null;
          };
          const prevMonthKey = (mk) => {
            const y = Number(mk.slice(0, 4)), m = Number(mk.slice(5, 7));
            return m === 1 ? (y - 1) + "-12" : y + "-" + String(m - 1).padStart(2, "0");
          };
          let kbTable = null, prevTable = null, prevPrevTable = null;
          if (ky === "nam") {
            kbTable = await lastKbTable(nam);
            prevTable = await lastKbTable(nam - 1);
            prevPrevTable = await lastKbTable(nam - 2);
          } else {
            kbTable = await monthTableExists(env, KENH_BAN_PREFIX, curMonths[0]);
            prevTable = await monthTableExists(env, KENH_BAN_PREFIX, prevMonths[0]);
            prevPrevTable = await monthTableExists(env, KENH_BAN_PREFIX, prevMonthKey(prevMonths[0]));
          }
          // Tap ma kenh cua cac dong trong 1 bang (ca 3 cot dinh danh).
          const kbCodesOf = (rows) => {
            const s = new Set();
            for (const r of rows || []) for (const c of [r.id_hrm, r.ma_kenh, r.iddaily]) { const k = normE(c || ""); if (k) s.add(k); }
            return s;
          };
          const kbRowKnown = (r, codeSet) => {
            if (!codeSet) return false;
            for (const c of [r.id_hrm, r.ma_kenh, r.iddaily]) { const k = normE(c || ""); if (k && codeSet.has(k)) return true; }
            return false;
          };
          const kbUnitName = {};
          for (const u of allUnits) kbUnitName[u.id] = u.ten_don_vi;
          // Dem DUQ trong `rows` chua co trong `baseCodes` (theo pham vi
          // tai khoan). wantByUnit=true thi gom them theo don vi.
          const countNewDuq = (rows, baseCodes, wantByUnit) => {
            let cnt = 0; const byUnitMap = {};
            for (const r of rows || []) {
              // Giai loai kenh giong he sync (dong bo kenh ban): hang_kenh
              // (admin dinh nghia o module 5.7) uu tien truoc, roi moi den
              // loai_kenh goc trong file — vi file ghi ten day du nhu
              // "Phap nhan cap TTKD" chu khong ghi ma DUQ.
              const rawLoai = (r.hang_kenh != null && String(r.hang_kenh).trim() !== "") ? r.hang_kenh : r.loai_kenh;
              if (normLoaiKenh(rawLoai) !== "DUQ") continue;
              const duid = r.don_vi_id != null && r.don_vi_id !== "" ? Number(r.don_vi_id) : unitNameToId[normU(r.don_vi || "")];
              if (scopeUnitIds !== null && (duid == null || !scopeUnitIds.includes(duid))) continue;
              if (ownOnly && normE(r.so_eload) !== meEload) continue;
              if (kbRowKnown(r, baseCodes)) continue;
              cnt++;
              if (wantByUnit) {
                const key = duid != null ? "id:" + duid : "ten:" + normU(r.don_vi || "");
                const b = byUnitMap[key] || (byUnitMap[key] = { don_vi_id: duid != null ? duid : null, ten: (duid != null ? kbUnitName[duid] : null) || r.don_vi || "Chưa xác định", count: 0 });
                b.count++;
              }
            }
            return { cnt, byUnit: Object.values(byUnitMap).sort((a, b) => b.count - a.count || String(a.ten).localeCompare(String(b.ten), "vi")) };
          };
          // Doc cac dong kenh_ban chi theo cot thuc te co trong bang
          // (bang seed toi thieu co the thieu id_hrm; bang import day du
          // luon co ca 3 cot ma). Cot ma nao vang thi dong do khong co ma
          // do de doi chieu.
          const kbFullRows = async (table, withImg) => {
            const cols = new Set((((await env.DB.prepare("PRAGMA table_info(" + table + ")").all()).results || []).map((c) => c.name)));
            const codeCols = ["id_hrm", "ma_kenh", "iddaily"].filter((c) => cols.has(c));
            const base = ["don_vi", "don_vi_id", "loai_kenh", "hang_kenh", "so_eload"].filter((c) => cols.has(c));
            const sel = base.concat(codeCols);
            if (withImg && cols.has("diem_ban_co_hinh_anh")) sel.push("diem_ban_co_hinh_anh");
            if (!sel.length) return { rows: [], hasImgCol: false };
            const rows = (await env.DB.prepare("SELECT " + sel.join(", ") + ' FROM "' + table + '"').all()).results || [];
            return { rows, hasImgCol: cols.has("diem_ban_co_hinh_anh") };
          };
          if (kbTable) {
            const { rows: krs, hasImgCol } = await kbFullRows(kbTable, true);
            let brandDuq = 0, brandImg = 0;
            for (const r of krs) {
              const rawLoai = (r.hang_kenh != null && String(r.hang_kenh).trim() !== "") ? r.hang_kenh : r.loai_kenh;
              if (normLoaiKenh(rawLoai) !== "DUQ") continue;
              const duid = r.don_vi_id != null && r.don_vi_id !== "" ? Number(r.don_vi_id) : unitNameToId[normU(r.don_vi || "")];
              if (scopeUnitIds !== null && (duid == null || !scopeUnitIds.includes(duid))) continue;
              if (ownOnly && normE(r.so_eload) !== meEload) continue;
              brandDuq++;
              if (hasImgCol && r.diem_ban_co_hinh_anh != null && String(r.diem_ban_co_hinh_anh).trim() !== "") brandImg++;
            }
            const prevRows = prevTable ? (await kbFullRows(prevTable, false)).rows : null;
            const prevCodes = prevRows ? kbCodesOf(prevRows) : null;
            const prevPrevCodes = prevPrevTable ? kbCodesOf((await kbFullRows(prevPrevTable, false)).rows) : null;
            const cur = countNewDuq(krs, prevCodes, true);
            const cnt = prevTable ? cur.cnt : null;
            const cntPrev = prevTable ? (prevPrevTable ? countNewDuq(prevRows, prevPrevCodes, false).cnt : null) : null;
            duqNew = { table: kbTable, has_table: true, prev_table: prevTable, has_prev_table: !!prevTable,
              count: cnt, count_prev: cntPrev, by_unit: prevTable ? cur.byUnit : [] };
            brand = { table: kbTable, has_table: true, has_column: hasImgCol, duq_total: brandDuq, duq_with_image: brandImg,
              ty_le: brandDuq > 0 ? Math.round(brandImg / brandDuq * 1000) / 10 : null };
          }
        } catch (e) { console.error("sales-overview duq-new:", e); }
        // Cham soc kenh DUQ theo don vi trong ky
        let careByUnit = [];
        try {
          await env.DB.prepare("CREATE TABLE IF NOT EXISTS dot_cham_soc (id INTEGER PRIMARY KEY AUTOINCREMENT, ten_dot TEXT NOT NULL, ghi_chu TEXT, nguoi_tao_id INTEGER, nguoi_tao_ten TEXT, created_at TEXT)").run();
          await env.DB.prepare("CREATE TABLE IF NOT EXISTS cham_soc (id INTEGER PRIMARY KEY AUTOINCREMENT, dot_id INTEGER NOT NULL, pos_user_id INTEGER NOT NULL, caregiver_id INTEGER, caregiver_ten TEXT, thoi_gian TEXT, lat REAL, lng REAL, khoang_cach_m REAL, anh_key TEXT, anh_thoi_gian TEXT, ghi_chu TEXT, y_kien TEXT)").run();
          if (duqPosIds.length) {
            const likeLen = ky === "nam" ? 4 : 7;
            const likeVal = ky === "nam" ? String(nam) : curMonths[0];
            // D1 chi cho toi da 100 tham so bind/cau — cau IN (...) theo danh
            // sach diem DUQ (toan tinh da hon 100 diem) nem loi "too many SQL
            // variables", try/catch nuot mat nen bang cham soc luon trong
            // (loi 13/11/2026: Dong Trieu da co luot cham soc nhung Dashboard
            // ban hang van bao "Chua co du lieu"). Lay tat ca luot cham soc
            // trong ky roi loc DUQ + gom theo don vi o JS — bang cham_soc chi
            // vai chuc dong/thang nen re.
            const duqSet = new Set(duqPosIds);
            const cr = await env.DB.prepare(
              "SELECT c.pos_user_id AS pid, p.don_vi_id AS duid " +
              "FROM cham_soc c JOIN nguoi_dung p ON p.id = c.pos_user_id " +
              "WHERE substr(c.thoi_gian, 1, " + likeLen + ") = ?"
            ).bind(likeVal).all();
            const careMap = {};
            for (const r of (cr.results || [])) {
              if (!duqSet.has(r.pid)) continue;
              const m = careMap[r.duid] || (careMap[r.duid] = { pos: new Set(), luot: 0 });
              m.pos.add(r.pid);
              m.luot++;
            }
            const unitDuqScale = {};
            const unitDuqExempt = {}; // don_vi_id -> Set id diem DUQ mien cham soc
            for (const e in posByEload) {
              const p = posByEload[e];
              if (!isDuqPos(p)) continue;
              if (scopeUnitIds !== null && !scopeUnitIds.includes(p.don_vi_id)) continue;
              unitDuqScale[p.don_vi_id] = (unitDuqScale[p.don_vi_id] || 0) + 1;
              if (p.mien_cham_soc) {
                const s = unitDuqExempt[p.don_vi_id] || (unitDuqExempt[p.don_vi_id] = new Set());
                s.add(p.id);
              }
            }
            const scopeDuids = scopeUnitIds === null ? Object.keys(unitDuqScale).map(Number) : scopeUnitIds.filter((id) => unitDuqScale[id]);
            const duidToName = {};
            for (const u of allUnits) duidToName[u.id] = u.ten_don_vi;
            careByUnit = scopeDuids.map((duid) => {
              const qm = unitDuqScale[duid] || 0;
              const cm = careMap[duid];
              const cs = cm ? cm.pos.size : 0;
              // Diem DUQ duoc danh dau "khong can cham soc" (o xa): van tinh
              // vao quy mo, va duoc cong vao tu so ty le cham soc nhu da
              // cham soc. Lay hop cua 2 tap (da tham + mien) de diem vua
              // duoc mien vua duoc tham that khong bi dem 2 lan.
              const ex = unitDuqExempt[duid] || new Set();
              let csAdj = cs;
              for (const pid of ex) if (!cm || !cm.pos.has(pid)) csAdj++;
              return { don_vi_id: duid, ten: duidToName[duid] || ("Đơn vị " + duid), quy_mo_duq: qm, duq_duoc_cs: csAdj, duq_mien_cs: ex.size, ty_le: qm > 0 ? Math.round(csAdj / qm * 1000) / 10 : null, luot: cm ? cm.luot : 0 };
            }).sort((a, b) => (b.ty_le || 0) - (a.ty_le || 0));
          }
        } catch (e) { console.error("sales-overview care:", e); }
        // Cham soc kenh DUQ theo file CSKBH import (01/12/2026): dung chung
        // buildCareNvkd (luat DUQ >=2 ngay khac nhau/thang). Chi danh gia DUQ.
        let careNvkd = { has_table: false, duq_total: 0, duq_cared: 0, ty_le: null };
        try {
          const rc = await buildCareNvkd(env, curMonths, scopeUnitIds);
          careNvkd = { has_table: (rc.tables || []).length > 0, duq_total: rc.tong.sl_duq, duq_cared: rc.tong.sl_duq_cs, ty_le: rc.tong.ty_le_duq };
        } catch (e) { console.error("sales-overview care-nvkd:", e); }
        // Danh gia bo sung (01/12/2026): DT BQ/DUQ co PSSL + ty le DUQ ban da
        // dich vu (vua co TB PTM moi vua co doanh thu ban goi).
        const avgRevDuqPssl = psslDuq > 0 ? Math.round(cur.revenue / psslDuq) : null;
        let multiDuq = 0;
        for (const e in cur.pos) {
          const pp = cur.pos[e];
          const p = posByEload[e];
          if (!p || !isDuqPos(p)) continue;
          if (pp.subs > 0 && pp.revenue > 0) multiDuq++;
        }
        const multiTyLe = scaleDuq > 0 ? Math.round(multiDuq / scaleDuq * 1000) / 10 : null;
        const trend = trendMonths.map((mk) => { const a = aggMonths([mk]); return { month: mk, subs: a.subs, revenue: Math.round(a.revenue) }; });
        const psslTrendMonths = ky === "nam" ? curMonths : months.slice(2);
        const psslTrend = psslTrendMonths.map((mk) => ({ month: mk, pssl: aggMonths([mk]).pssl.size, ke_hoach: planSum([mk], "pssl") }));
        const tyle = (actual, kh) => kh > 0 ? Math.round(actual / kh * 1000) / 10 : null;
        const by_unit = Object.keys(cur.units).map((nu) => {
          const a = cur.units[nu], b = prev.units[nu] || { subs: 0, revenue: 0 };
          const kP = unitPlan(nu, curMonths, "pssl"), kS = unitPlan(nu, curMonths, "subs"), kR = unitPlan(nu, curMonths, "revenue");
          return { name: a.name, subs: a.subs, revenue: Math.round(a.revenue), pssl: a.pssl.size,
            subs_c1: b.subs, subs_c1_pct: pct(a.subs, b.subs),
            rev_c1: Math.round(b.revenue), rev_c1_pct: pct(a.revenue, b.revenue),
            kh_pssl: kP, tyle_pssl: tyle(a.pssl.size, kP),
            kh_subs: kS, tyle_subs: tyle(a.subs, kS),
            kh_rev: Math.round(kR), tyle_rev: tyle(a.revenue, kR) };
        }).sort((x, y) => (y.revenue + y.subs) - (x.revenue + x.subs));
        // Thong tin kenh ban theo thang (uu tien bang kenh_ban cua thang hien tai
        // trong ky): ten diem ban + nhan vien quan ly (map qua bang cbcnv
        // cung thang). Hien thi bo sung, khong doi logic tong hop.
        let chanInfo = {};
        try {
          const kbT = curMonths.length ? await monthTableExists(env, KENH_BAN_PREFIX, curMonths[0]) : null;
          if (kbT) {
            const cbT = await monthTableExists(env, CBCNV_PREFIX, curMonths[0]);
            const mgr = {};
            if (cbT) {
              const mrs = (await env.DB.prepare('SELECT * FROM "' + cbT + '"').all()).results || [];
              for (const m of mrs) {
                const nm = m.ho_ten || "";
                if (!nm) continue;
                const kS = String(m.ma_smcs == null ? "" : m.ma_smcs).trim();
                const kH = String(m.ma_hrm == null ? "" : m.ma_hrm).trim();
                const kU = String(m.user_ccbs == null ? "" : m.user_ccbs).trim();
                if (kS && !mgr[kS]) mgr[kS] = nm;
                if (kH && !mgr[kH]) mgr[kH] = nm;
                if (kU && !mgr[kU]) mgr[kU] = nm;
              }
            }
            const krs = (await env.DB.prepare('SELECT * FROM "' + kbT + '"').all()).results || [];
            for (const r of krs) {
              const qlKey = String(r.ma_nv_quan_ly == null ? "" : r.ma_nv_quan_ly).trim();
              const ucKey = String(r.user_ccbs == null ? "" : r.user_ccbs).trim();
              const info = { ten_diem_ban: r.ten_diem_ban || "", quan_ly: mgr[qlKey] || mgr[ucKey] || "" };
              const k1 = String(r.ma_kenh == null ? "" : r.ma_kenh).trim();
              const k1b = String(r.iddaily == null ? "" : r.iddaily).trim();
              const k1c = String(r.id_hrm == null ? "" : r.id_hrm).trim();
              const k2 = String(r.so_eload == null ? "" : r.so_eload).trim().toUpperCase().replace(/\s+/g, "");
              if (k1 && !chanInfo[k1]) chanInfo[k1] = info;
              if (k1b && !chanInfo[k1b]) chanInfo[k1b] = info;
              if (k1c && !chanInfo[k1c]) chanInfo[k1c] = info;
              if (k2 && !chanInfo[k2]) chanInfo[k2] = info;
            }
          }
        } catch (e2) { /* bo qua khi chua co bang thang */ }
        // Liet ke TOAN BO diem ban trong pham vi (ke ca diem chua co PSSL trong ky);
        // bo loc "Diem ban PSSL" tren giao dien se loc hien thi (mac dinh: Co PSSL).
        const by_pos = Object.keys(posByEload).filter((e) => {
          const p = posByEload[e];
          if (scopeUnitIds !== null && !scopeUnitIds.includes(p.don_vi_id)) return false;
          if (ownOnly && e !== meEload) return false;
          return true;
        }).map((e) => {
          const info = posByEload[e] || {};
          const ci = chanInfo[info.ma_kenh || ""] || chanInfo[e] || {};
          const a = cur.pos[e] || { subs: 0, revenue: 0 }, b = prev.pos[e] || { subs: 0, revenue: 0 };
          return { eload: info.so_eload || e, ma_kenh: info.ma_kenh || "", ho_ten: info.ho_ten || e,
            ten_diem_ban: ci.ten_diem_ban || "", quan_ly: ci.quan_ly || info.ten_nhan_vien || "", // fallback: ten NV quan ly luu tren chinh tai khoan diem ban (module Quan ly kenh ban hien ten nay nen luon co; chanInfo chi co khi ma/Eload khop duoc bang kenh_ban)
            don_vi_id: info.don_vi_id || null, don_vi_ten: info.don_vi_ten || "",
            loai_kenh: info.loai_kenh || "",
            subs: a.subs, revenue: Math.round(a.revenue),
            subs_c1: b.subs, subs_c1_pct: pct(a.subs, b.subs),
            rev_c1: Math.round(b.revenue), rev_c1_pct: pct(a.revenue, b.revenue),
            pssl: cur.pssl.has(e) ? 1 : 0 };
        }).sort((x, y) => (y.revenue + y.subs) - (x.revenue + x.subs));
        const sortVi = (a, b) => String(a).localeCompare(String(b), "vi");
        return json({
          ok: true, ky, thang: ky === "thang" ? curMonths[0] : null, nam: ky === "nam" ? nam : null,
          period_label: periodLabel, cmp1_label, cmp2_label,
          types_count: stypes.length, has_subtype_col: hasSubtypeCol,
          has_subs_src: hasSubsSrc, has_rev_src: hasRevSrc,
          kpi: {
            subs: cur.subs, subs_c1: prev.subs, subs_c1_pct: pct(cur.subs, prev.subs),
            subs_c2: c2.subs, subs_c2_pct: c2Months.length ? pct(cur.subs, c2.subs) : null,
            rev: Math.round(cur.revenue), rev_c1: Math.round(prev.revenue), rev_c1_pct: pct(cur.revenue, prev.revenue),
            rev_c2: Math.round(c2.revenue), rev_c2_pct: c2Months.length ? pct(cur.revenue, c2.revenue) : null,
            kh_subs: khSubs, tyle_subs: tyle(cur.subs, khSubs),
            kh_rev: Math.round(khRev), tyle_rev: tyle(cur.revenue, khRev),
          },
          trend,
          pssl: { count: psslCount, c1: psslPrev, c1_pct: pct(psslCount, psslPrev),
            c2: c2.pssl.size, c2_pct: c2Months.length ? pct(psslCount, c2.pssl.size) : null,
            ke_hoach: khPssl, ty_le: tyle(psslCount, khPssl), trend: psslTrend },
          duq: { quy_mo: scaleDuq, pssl: psslDuq, ty_le: tyleDuq, ty_le_c1: tyleDuqPrev,
            ty_le_c1_pct: (tyleDuq != null && tyleDuqPrev != null && tyleDuqPrev > 0) ? Math.round((tyleDuq - tyleDuqPrev) / tyleDuqPrev * 1000) / 10 : null,
            ty_le_c2: tyleDuqC2,
            ty_le_c2_pct: (tyleDuq != null && tyleDuqC2 != null && tyleDuqC2 > 0) ? Math.round((tyleDuq - tyleDuqC2) / tyleDuqC2 * 1000) / 10 : null },
          duq_new: duqNew,
          extra: {
            avg_rev_duq_pssl: avgRevDuqPssl,
            brand,
            care_nvkd: careNvkd,
            multi: { duq_total: scaleDuq, duq_multi: multiDuq, ty_le: multiTyLe },
          },
          care: { by_unit: careByUnit },
          by_unit, by_pos,
          loai_tb_values: [...stSet].sort(sortVi),
        });
      }

      if (path === "/api/ptm-dashboard" && method === "GET") {
        if (!hasModule(me, "ptmdash")) return err("Tai khoan khong co quyen xem Dashboard di dong PTM", 403);
        const types = await getDataTypes(env);
        const stypes = types.filter((x) => {
          if (x.sales_kind === "san_luong") return x.sales_unit_col && x.sales_eload_col;
          return (x.sales_kind === "doanh_thu" || !x.sales_kind) && x.sales_unit_col && x.sales_eload_col && x.sales_price_col;
        });
        if (!stypes.length) return err("Chua co loai du lieu nao duoc khai bao dung cho Dashboard di dong PTM. Vao Quan ly du lieu dau vao > Quan ly loai du lieu de thiet lap.", 422);
        const nowS = saigonNow();
        let thang = String(url.searchParams.get("thang") || "").trim();
        if (!/^\d{4}-\d{2}$/.test(thang)) thang = nowS.slice(0, 7);
        const y = Number(thang.slice(0, 4)), m = Number(thang.slice(5, 7));
        // Cua so: tu dau nam den thang dang xem + thang truoc (T-1) + cung ky nam truoc.
        const ytd = [];
        for (let mm = 1; mm <= m; mm++) ytd.push(y + "-" + String(mm).padStart(2, "0"));
        const prevM = m === 1 ? (y - 1) + "-12" : y + "-" + String(m - 1).padStart(2, "0");
        const c2M = (y - 1) + "-" + String(m).padStart(2, "0");
        const monthSet = new Set([...ytd, prevM, c2M]);
        const normE = (s) => String(s == null ? "" : s).trim().toUpperCase().replace(/\s+/g, "");
        const normU = (s) => String(s == null ? "" : s).trim().toLowerCase()
          .normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d")
          .replace(/[–—−‐‒]/g, "-").replace(/\s+/g, " ").replace(/\s*-\s*/g, "-");
        const normFlat = (s) => normU(s).replace(/[^a-z0-9]/g, "");
        const allUnits = (await env.DB.prepare("SELECT id, ten_don_vi FROM don_vi").all()).results || [];
        const unitNameToId = {};
        for (const u of allUnits) unitNameToId[normU(u.ten_don_vi)] = u.id;
        const duidToName = {};
        for (const u of allUnits) duidToName[u.id] = u.ten_don_vi;
        // Thu tu don vi co dinh (giong bang diem tin): Ha Long, Uong Bi, Cam Pha,
        // Tien Yen, Mong Cai, Bai Chay, Dong Trieu, Van Don - Co To, roi cac don vi khac.
        const UNIT_ORDER = ["vnpt ha long", "vnpt uong bi", "vnpt cam pha", "vnpt tien yen", "vnpt mong cai", "vnpt bai chay", "vnpt dong trieu", "vnpt van don-co to"];
        const unitRank = (name) => { const i = UNIT_ORDER.indexOf(normU(name)); return i === -1 ? 99 : i; };
        const unitSort = (a, b) => unitRank(a.name) - unitRank(b.name) || String(a.name).localeCompare(String(b.name), "vi");
        let scopeUnitIds = null, scopeNames = null;
        const leaderScoped = isLeaderLike && me.don_vi_id;
        if (leaderScoped) {
          const urs = (await env.DB.prepare(unitSubtreeCTE() + " SELECT d.id, d.ten_don_vi FROM don_vi d WHERE d.id IN (SELECT id FROM subtree)").bind(me.don_vi_id).all()).results || [];
          scopeUnitIds = urs.map((u) => u.id);
          scopeNames = new Set(urs.map((u) => normU(u.ten_don_vi)));
        } else if (!isPrivileged) {
          scopeUnitIds = me.don_vi_id ? [me.don_vi_id] : [];
        }
        const ownOnly = !isPrivileged && !leaderScoped;
        const meEload = normE(me.so_eload || "");
        let filterDuid = null;
        const dvParam = String(url.searchParams.get("don_vi") || "").trim();
        if (dvParam && /^\d+$/.test(dvParam)) filterDuid = Number(dvParam);
        if (filterDuid != null && scopeUnitIds !== null && !scopeUnitIds.includes(filterDuid)) return err("Don vi nam ngoai pham vi xem cua tai khoan", 403);
        const posRows = (await env.DB.prepare(
          "SELECT u.id, u.ho_ten, u.ten_nhan_vien, u.ma_kenh, u.so_eload, u.don_vi_id, u.loai_kenh, d.ten_don_vi AS don_vi_ten " +
          "FROM nguoi_dung u LEFT JOIN don_vi d ON d.id = u.don_vi_id " +
          "WHERE u.role = 'user' AND u.so_eload IS NOT NULL AND TRIM(u.so_eload) != ''"
        ).all()).results || [];
        const posByEload = {};
        for (const pr2 of posRows) { const e = normE(pr2.so_eload); if (e && !posByEload[e]) posByEload[e] = pr2; }
        const posByCode = await buildPosCodeMap(env, posByEload, normE, thang);
        const isDuqPos = (p) => normLoaiKenh(p.loai_kenh) === "DUQ";
        // NV quan ly (NVKD) cua tung diem ban theo bang kenh_ban + cbcnv cua thang
        // dang xem (giong chanInfo cua /api/sales-overview).
        const chanMgr = {};
        try {
          const kbT = await monthTableExists(env, KENH_BAN_PREFIX, thang);
          if (kbT) {
            const cbT = await monthTableExists(env, CBCNV_PREFIX, thang);
            const mgr = {};
            if (cbT) {
              const mrs = (await env.DB.prepare('SELECT * FROM "' + cbT + '"').all()).results || [];
              for (const mm2 of mrs) {
                const nm = mm2.ho_ten || "";
                if (!nm) continue;
                for (const kk of ["ma_smcs", "ma_hrm", "user_ccbs"]) {
                  const kv = String(mm2[kk] == null ? "" : mm2[kk]).trim();
                  if (kv && !mgr[kv]) mgr[kv] = nm;
                }
              }
            }
            const krs = (await env.DB.prepare('SELECT * FROM "' + kbT + '"').all()).results || [];
            for (const r of krs) {
              const qlKey = String(r.ma_nv_quan_ly == null ? "" : r.ma_nv_quan_ly).trim();
              const ucKey = String(r.user_ccbs == null ? "" : r.user_ccbs).trim();
              const nm = mgr[qlKey] || mgr[ucKey] || "";
              for (const kk of ["ma_kenh", "iddaily", "id_hrm"]) {
                const kv = String(r[kk] == null ? "" : r[kk]).trim();
                if (kv && !chanMgr[kv]) chanMgr[kv] = nm;
              }
              const e2 = normE(r.so_eload);
              if (e2 && !chanMgr[e2]) chanMgr[e2] = nm;
            }
          }
        } catch (e2) { /* bo qua khi chua co bang thang */ }
        // Quy mo NVKD theo don vi: so ma NV quan ly khac nhau trong bang kenh_ban
        // cua thang dang xem (mau so cho ty le NVKD co PTM).
        const nvkdRoster = {};
        try {
          const kbT2 = await monthTableExists(env, KENH_BAN_PREFIX, thang);
          if (kbT2) {
            const krs2 = (await env.DB.prepare('SELECT don_vi, don_vi_id, ma_nv_quan_ly FROM "' + kbT2 + '"').all()).results || [];
            const seen = {};
            for (const r of krs2) {
              const code = String(r.ma_nv_quan_ly == null ? "" : r.ma_nv_quan_ly).trim();
              if (!code) continue;
              let duid = r.don_vi_id != null && r.don_vi_id !== "" ? Number(r.don_vi_id) : unitNameToId[normU(r.don_vi || "")];
              if (duid == null) continue;
              if (scopeUnitIds !== null && !scopeUnitIds.includes(duid)) continue;
              const s = seen[duid] || (seen[duid] = new Set());
              s.add(code);
            }
            for (const k in seen) nvkdRoster[k] = seen[k].size;
          }
        } catch (e3) { /* bo qua */ }
        const newAgg = () => ({ subs: 0, subs_tt: 0, subs_ts: 0, subs_khac: 0, revenue: 0, rev_tt: 0, rev_ts: 0, rev_khac: 0 });
        const perMonth = {};
        const pkgAgg = {};
        let pkgCol = null;
        const stSet = new Set();
        let hasSubtypeCol = false;
        for (const t of stypes) {
          const isSubsSrc = t.sales_kind === "san_luong";
          const needPrice = !isSubsSrc;
          const isSubsRevSrc = isSubsSrc && salesTypeHasRevenue(t);
          const needCols = [t.sales_unit_col, t.sales_eload_col];
          if (t.sales_price_col && needPrice) needCols.push(t.sales_price_col);
          if (t.sales_qty_col) needCols.push(t.sales_qty_col);
          if (t.sales_result_col) needCols.push(t.sales_result_col);
          if (t.sales_subtype_col) { needCols.push(t.sales_subtype_col); hasSubtypeCol = true; }
          const tables = await listMonthlyTables(env, t.prefix);
          for (const tbl of tables) {
            const mk = tableMonthKey(tbl);
            if (!mk || !monthSet.has(mk)) continue;
            const cols = (await env.DB.prepare("PRAGMA table_info(" + tbl + ")").all()).results || [];
            const cn = new Set(cols.map((c) => c.name));
            if (!needCols.every((c) => cn.has(c))) continue;
            // Cot goi cuoc: ten cot chua "goi" (uu tien ten_goi / goi_cuoc).
            // Loai cot tien/chu ky (tien_goi, chu_ky_goi, gia_goi cua mau
            // TNTTTB 47 cot) — gom theo so tien thi bieu do goi cuoc sai.
            let tblPkgCol = null;
            {
              let best = null, bestScore = -1;
              for (const c of cn) {
                const f = normFlat(c);
                if (!f.includes("goi")) continue;
                if (f === "tiengoi" || f === "chukygoi" || f === "giagoi" || f.startsWith("tien")) continue;
                const score = f.startsWith("ten") ? 3 : f === "goicuoc" ? 2 : 1;
                if (score > bestScore) { bestScore = score; best = c; }
              }
              if (best && !pkgCol) pkgCol = best;
              tblPkgCol = best;
            }
            let loaiDonCol = null, vaiTroCol = null;
            if (isSubsSrc) {
              for (const c of cn) {
                const cl = String(c).toLowerCase();
                if (cl === "loai_don") loaiDonCol = c;
                else if (cl === "vai_tro" || cl === "vaitro") vaiTroCol = c;
              }
            }
            const rows = (await env.DB.prepare("SELECT * FROM " + tbl).all()).results || [];
            for (const r of rows) {
              let e = normE(r[t.sales_eload_col]);
              let pos = posByEload[e];
              if (!pos && t.sales_kenh_col && cn.has(t.sales_kenh_col)) {
                const code = normE(r[t.sales_kenh_col]);
                if (code) { pos = posByCode[code]; if (pos) e = normE(pos.so_eload); }
              }
              if (!pos) continue;
              const rawU = String(r[t.sales_unit_col] == null ? "" : r[t.sales_unit_col]).trim();
              const nu = normU(rawU);
              if (scopeNames && !scopeNames.has(nu)) continue;
              if (ownOnly && e !== meEload) continue;
              const duid = unitNameToId[nu];
              if (filterDuid != null && duid !== filterDuid) continue;
              const kq = t.sales_result_col ? String(r[t.sales_result_col] == null ? "" : r[t.sales_result_col]).trim() : "";
              if (kq && kq.toLowerCase() === "đăng ký không thành công") continue;
              const st = t.sales_subtype_col ? String(r[t.sales_subtype_col] == null ? "" : r[t.sales_subtype_col]).trim() : "";
              if (t.sales_subtype_col) stSet.add(st || "(Trống)");
              if (isSubsSrc && loaiDonCol) {
                const ld = r[loaiDonCol];
                if (ld == null || String(ld).trim() === "") continue;
              }
              let isDuqRow = true;
              if (isSubsSrc && vaiTroCol) isDuqRow = normLoaiKenh(r[vaiTroCol]) === "DUQ";
              let qty = t.sales_qty_col ? toNumber(r[t.sales_qty_col]) : 0;
              if (!qty || qty <= 0) qty = 1;
              const subAdd = isSubsSrc && isDuqRow ? qty : 0;
              const revOf = salesRevenueOf(t, r, cn, qty);
              const revAdd = ((!isSubsSrc && needPrice) || (isSubsRevSrc && isDuqRow)) && revOf !== null ? revOf : 0;
              if (!subAdd && !revAdd) continue;
              // Phan loai tra truoc / tra sau theo cot subtype (neu co).
              const stf = normFlat(st);
              const cls = stf.includes("truoc") ? "tt" : stf.includes("sau") ? "ts" : "khac";
              const pm = perMonth[mk] || (perMonth[mk] = { ...newAgg(), units: {}, pos: {} });
              pm.subs += subAdd; pm.revenue += revAdd;
              if (cls === "tt") { pm.subs_tt += subAdd; pm.rev_tt += revAdd; }
              else if (cls === "ts") { pm.subs_ts += subAdd; pm.rev_ts += revAdd; }
              else { pm.subs_khac += subAdd; pm.rev_khac += revAdd; }
              const u = pm.units[nu] || (pm.units[nu] = { name: rawU || "(Chưa xác định)", duid: duid != null ? duid : null, ...newAgg() });
              u.subs += subAdd; u.revenue += revAdd;
              if (cls === "tt") { u.subs_tt += subAdd; u.rev_tt += revAdd; }
              else if (cls === "ts") { u.subs_ts += subAdd; u.rev_ts += revAdd; }
              else { u.subs_khac += subAdd; u.rev_khac += revAdd; }
              const pp = pm.pos[e] || (pm.pos[e] = { subs: 0, revenue: 0 });
              pp.subs += subAdd; pp.revenue += revAdd;
              if (tblPkgCol && mk === thang) {
                const gv = String(r[tblPkgCol] == null ? "" : r[tblPkgCol]).trim();
                if (gv) {
                  const g = pkgAgg[gv] || (pkgAgg[gv] = { goi: gv, subs: 0, revenue: 0 });
                  g.subs += subAdd; g.revenue += revAdd;
                }
              }
            }
          }
        }
        const aggMonths = (mks) => {
          const a = { ...newAgg(), units: {}, pos: {} };
          for (const mk of mks) {
            const pm = perMonth[mk]; if (!pm) continue;
            a.subs += pm.subs; a.subs_tt += pm.subs_tt; a.subs_ts += pm.subs_ts; a.subs_khac += pm.subs_khac;
            a.revenue += pm.revenue; a.rev_tt += pm.rev_tt; a.rev_ts += pm.rev_ts; a.rev_khac += pm.rev_khac;
            for (const nu in pm.units) {
              const s = pm.units[nu];
              const u = a.units[nu] || (a.units[nu] = { name: s.name, duid: s.duid, ...newAgg() });
              u.subs += s.subs; u.subs_tt += s.subs_tt; u.subs_ts += s.subs_ts; u.subs_khac += s.subs_khac;
              u.revenue += s.revenue; u.rev_tt += s.rev_tt; u.rev_ts += s.rev_ts; u.rev_khac += s.rev_khac;
            }
            for (const e in pm.pos) {
              const s = pm.pos[e];
              const pp = a.pos[e] || (a.pos[e] = { subs: 0, revenue: 0 });
              pp.subs += s.subs; pp.revenue += s.revenue;
            }
          }
          return a;
        };
        const cur = aggMonths([thang]), prev = aggMonths([prevM]), c2 = aggMonths([c2M]);
        const pct = (a, b) => b > 0 ? Math.round((a - b) / b * 1000) / 10 : null;
        const tyle = (actual, kh) => kh > 0 ? Math.round(actual / kh * 1000) / 10 : null;
        await ensureKeHoach(env);
        const planRows = ((await env.DB.prepare("SELECT thang, don_vi_id, loai, so_luong FROM ke_hoach").all()).results || []);
        const planSum = (mks, loai) => {
          let total = 0, hasUnit = false;
          for (const mk of mks) {
            const rows = planRows.filter((r) => r.thang === mk && r.loai === loai);
            const urows = rows.filter((r) => r.don_vi_id !== 0 && (scopeUnitIds === null || scopeUnitIds.includes(r.don_vi_id)) && (filterDuid == null || r.don_vi_id === filterDuid));
            if (urows.length) { hasUnit = true; total += urows.reduce((a, r) => a + (Number(r.so_luong) || 0), 0); }
          }
          if (!hasUnit && scopeUnitIds === null && filterDuid == null) {
            for (const mk of mks) {
              const g = planRows.find((r) => r.thang === mk && r.loai === loai && r.don_vi_id === 0);
              if (g) total += Number(g.so_luong) || 0;
            }
          }
          return total;
        };
        const unitPlan = (nu, mks, loai) => {
          const uid = unitNameToId[nu];
          if (!uid) return 0;
          let s = 0;
          for (const mk of mks) {
            const r = planRows.find((x) => x.thang === mk && x.loai === loai && x.don_vi_id === uid);
            if (r) s += Number(r.so_luong) || 0;
          }
          return s;
        };
        const khSubs = planSum([thang], "subs"), khRev = planSum([thang], "revenue");
        // NVKD: gom theo NV quan ly cua diem ban (ten tu chanMgr, fallback
        // ten_nhan_vien tren tai khoan diem ban — giong by_pos cua sales-overview).
        const nvkdMap = {};
        for (const e in cur.pos) {
          const p = posByEload[e] || {};
          const nm = chanMgr[p.ma_kenh || ""] || chanMgr[e] || p.ten_nhan_vien || "(Chưa xác định)";
          const duid = p.don_vi_id != null ? p.don_vi_id : null;
          const key = nm + "|" + (duid == null ? "" : duid);
          const n = nvkdMap[key] || (nvkdMap[key] = { ten: nm, don_vi_id: duid, don_vi: duid != null ? (duidToName[duid] || "") : (p.don_vi_ten || ""), subs: 0, revenue: 0 });
          n.subs += cur.pos[e].subs; n.revenue += cur.pos[e].revenue;
        }
        const nvkdList = Object.values(nvkdMap).filter((n) => n.subs > 0 || n.revenue > 0);
        const topNvkd = [...nvkdList].sort((a, b) => b.revenue - a.revenue || b.subs - a.subs || a.ten.localeCompare(b.ten, "vi")).slice(0, 10)
          .map((n) => ({ ten: n.ten, don_vi: n.don_vi, subs: n.subs, revenue: Math.round(n.revenue) }));
        const bottomNvkd = [...nvkdList].sort((a, b) => a.revenue - b.revenue || a.subs - b.subs || a.ten.localeCompare(b.ten, "vi")).slice(0, 10)
          .map((n) => ({ ten: n.ten, don_vi: n.don_vi, subs: n.subs, revenue: Math.round(n.revenue) }));
        const SUBS_GROUPS = [[0, 25], [25, 30], [30, 35], [35, 40], [40, 45], [45, Infinity]];
        const REV_GROUPS = [[0, 5000000], [5000000, 10000000], [10000000, 15000000], [15000000, Infinity]];
        const groupsSubs = {}, groupsRev = {};
        for (const n of nvkdList) {
          const key = n.don_vi || "(Chưa xác định)";
          const gs = groupsSubs[key] || (groupsSubs[key] = { don_vi: key, g: [0, 0, 0, 0, 0, 0], total: 0 });
          const gr = groupsRev[key] || (groupsRev[key] = { don_vi: key, g: [0, 0, 0, 0], total: 0 });
          for (let i = 0; i < SUBS_GROUPS.length; i++) if (n.subs >= SUBS_GROUPS[i][0] && n.subs < SUBS_GROUPS[i][1]) { gs.g[i]++; break; }
          for (let i = 0; i < REV_GROUPS.length; i++) if (n.revenue >= REV_GROUPS[i][0] && n.revenue < REV_GROUPS[i][1]) { gr.g[i]++; break; }
          gs.total++; gr.total++;
        }
        const groupsSubsArr = Object.values(groupsSubs).sort((a, b) => unitRank(a.don_vi) - unitRank(b.don_vi) || a.don_vi.localeCompare(b.don_vi, "vi"));
        const groupsRevArr = Object.values(groupsRev).sort((a, b) => unitRank(a.don_vi) - unitRank(b.don_vi) || a.don_vi.localeCompare(b.don_vi, "vi"));
        const groupsSubsTotal = [0, 0, 0, 0, 0, 0];
        const groupsRevTotal = [0, 0, 0, 0];
        for (const g of groupsSubsArr) g.g.forEach((v, i) => groupsSubsTotal[i] += v);
        for (const g of groupsRevArr) g.g.forEach((v, i) => groupsRevTotal[i] += v);
        // Goi cuoc: top 5 theo san luong, con lai gom "Cac goi khac" (chi tinh
        // thang dang xem — giong cac bang top 10).
        const pkgRows = Object.values(pkgAgg).filter((g) => g.subs > 0 || g.revenue > 0).sort((a, b) => b.subs - a.subs || b.revenue - a.revenue);
        let packages = [];
        if (pkgRows.length > 5) {
          const top = pkgRows.slice(0, 5);
          const rest = pkgRows.slice(5);
          packages = top.map((g) => ({ goi: g.goi, subs: g.subs, revenue: Math.round(g.revenue) }));
          packages.push({ goi: "Các gói khác", subs: rest.reduce((a, g) => a + g.subs, 0), revenue: Math.round(rest.reduce((a, g) => a + g.revenue, 0)) });
        } else {
          packages = pkgRows.map((g) => ({ goi: g.goi, subs: g.subs, revenue: Math.round(g.revenue) }));
        }
        const byUnit = Object.keys(cur.units).map((nu) => {
          const a = cur.units[nu], b = prev.units[nu] || { ...newAgg() };
          const kS = unitPlan(nu, [thang], "subs"), kR = unitPlan(nu, [thang], "revenue");
          const roster = a.duid != null ? (nvkdRoster[a.duid] || 0) : 0;
          const ptmCount = nvkdList.filter((n) => n.don_vi_id === a.duid || (a.duid == null && n.don_vi === a.name)).length;
          return { don_vi_id: a.duid, name: a.name,
            subs: a.subs, subs_tt: a.subs_tt, subs_ts: a.subs_ts, subs_khac: a.subs_khac,
            revenue: Math.round(a.revenue), rev_tt: Math.round(a.rev_tt), rev_ts: Math.round(a.rev_ts), rev_khac: Math.round(a.rev_khac),
            subs_c1: b.subs, subs_c1_pct: pct(a.subs, b.subs),
            rev_c1: Math.round(b.revenue), rev_c1_pct: pct(a.revenue, b.revenue),
            kh_subs: kS, tyle_subs: tyle(a.subs, kS),
            kh_rev: Math.round(kR), tyle_rev: tyle(a.revenue, kR),
            nvkd_total: roster, nvkd_ptm: ptmCount,
            tyle_nvkd_ptm: roster > 0 ? Math.round(ptmCount / roster * 1000) / 10 : null,
            avg_subs: ptmCount > 0 ? Math.round(a.subs / ptmCount * 10) / 10 : null,
            avg_rev: ptmCount > 0 ? Math.round(a.revenue / ptmCount) : null };
        }).sort(unitSort);
        const trend = ytd.map((mk) => {
          const a = aggMonths([mk]);
          return { month: mk, subs: a.subs, revenue: Math.round(a.revenue),
            kh_subs: planSum([mk], "subs"), kh_rev: Math.round(planSum([mk], "revenue")) };
        });
        const nvkdTotal = filterDuid != null ? (nvkdRoster[filterDuid] || 0) : Object.values(nvkdRoster).reduce((a, v) => a + v, 0);
        return json({
          ok: true, thang, period_label: "tháng " + m + "/" + y,
          don_vi: filterDuid, has_subtype_col: hasSubtypeCol,
          subtypes: [...stSet].sort((a, b) => String(a).localeCompare(String(b), "vi")),
          pkg_col: pkgCol,
          kpi: { subs: cur.subs, subs_tt: cur.subs_tt, subs_ts: cur.subs_ts, subs_khac: cur.subs_khac,
            rev: Math.round(cur.revenue), rev_tt: Math.round(cur.rev_tt), rev_ts: Math.round(cur.rev_ts), rev_khac: Math.round(cur.rev_khac),
            subs_c1: prev.subs, subs_c1_pct: pct(cur.subs, prev.subs),
            rev_c1: Math.round(prev.revenue), rev_c1_pct: pct(cur.revenue, prev.revenue),
            subs_c2: c2.subs, subs_c2_pct: pct(cur.subs, c2.subs),
            rev_c2: Math.round(c2.revenue), rev_c2_pct: pct(cur.revenue, c2.revenue),
            kh_subs: khSubs, tyle_subs: tyle(cur.subs, khSubs),
            kh_rev: Math.round(khRev), tyle_rev: tyle(cur.revenue, khRev) },
          by_unit: byUnit, trend, packages,
          top_nvkd: topNvkd, bottom_nvkd: bottomNvkd,
          groups_subs: groupsSubsArr, groups_subs_total: groupsSubsTotal,
          groups_rev: groupsRevArr, groups_rev_total: groupsRevTotal,
          nvkd_total: nvkdTotal, nvkd_ptm_total: nvkdList.length,
        });
      }
      if (path === "/api/sales-dashboard" && method === "GET") {
        if (!hasModule(me, "salesdash")) return err("Tai khoan khong co quyen xem Dashboard ban hang", 403);
        const types = await getDataTypes(env);
        const loai = (url.searchParams.get("loai") || "").toUpperCase();
        const t = types.find((x) => x.code === loai);
        if (!t) return err("Chua chon loai du lieu ban hang", 422);
        const salesKind = t.sales_kind || "";
        // Doanh thu: can Ten don vi + So Eload + Gia goi.
        // San luong PTTB: can Ten don vi + So Eload (khong can Gia goi).
        const needPrice = salesKind !== "san_luong";
        if (!t.sales_unit_col || !t.sales_eload_col || (needPrice && !t.sales_price_col))
          return err("Loai du lieu " + t.code + " chua cau hinh du cot cho Dashboard ban hang (can: cot Ten don vi, cot So Eload" + (needPrice ? ", cot Gia goi" : "") + "). Vao Cai dat > Loai du lieu de thiet lap.", 422);
        const from = url.searchParams.get("from") || "0000-01-01";
        const to = url.searchParams.get("to") || "9999-12-31";
        // Map Eload -> diem ban (chi tinh thue bao do Eload cua diem ban phat trien)
        const normE = (s) => String(s == null ? "" : s).trim().toUpperCase().replace(/\s+/g, "");
        const posRows = (await env.DB.prepare(
          "SELECT u.id, u.ho_ten, u.ma_kenh, u.so_eload, u.don_vi_id, d.ten_don_vi AS don_vi_ten " +
          "FROM nguoi_dung u LEFT JOIN don_vi d ON d.id = u.don_vi_id " +
          "WHERE u.role = 'user' AND u.so_eload IS NOT NULL AND TRIM(u.so_eload) != ''"
        ).all()).results || [];
        const posByEload = {};
        for (const pr2 of posRows) { const e = normE(pr2.so_eload); if (e && !posByEload[e]) posByEload[e] = pr2; }
        // Fallback khop theo ma kenh (khi so Eload khong khop): lay bang
        // kenh_ban cua thang cuoi trong khoang ngay dang xem.
        const posByCode = await buildPosCodeMap(env, posByEload, normE, (to || "").slice(0, 7) || null);
        // Chuan hoa ten don vi de map vao cay don vi (lanh dao / chuyen vien)
        const normU = (s) => String(s == null ? "" : s).trim().toLowerCase()
          .normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d")
          .replace(/[–—−‐‒]/g, "-").replace(/\s+/g, " ").replace(/\s*-\s*/g, "-");
        let scopeNames = null;
        const leaderScoped = isLeaderLike && me.don_vi_id;
        if (leaderScoped) {
          const urs = (await env.DB.prepare(unitSubtreeCTE() + " SELECT d.id, d.ten_don_vi FROM don_vi d WHERE d.id IN (SELECT id FROM subtree)").bind(me.don_vi_id).all()).results || [];
          scopeNames = new Set(urs.map((u) => normU(u.ten_don_vi)));
        }
        const ownOnly = !isPrivileged && !leaderScoped;
        const meEload = normE(me.so_eload || "");
        const byMonth = {}, byUnit = {}, byPos = {};
        const skippedTables = [];
        const needCols = [t.sales_unit_col, t.sales_eload_col];
        // Cot gia chi bat buoc voi loai doanh thu; voi loai san_luong (TNTTTB)
        // no la tuy chon — bang nao thieu cot gia van dem thue bao binh thuong
        // (doanh thu chi tinh khi bang co cot gia; ham nay von da tinh doanh
        // thu tu cot gia cho moi loai).
        if (t.sales_price_col && needPrice) needCols.push(t.sales_price_col);
        // sales_kenh_col KHONG dua vao needCols: no chi phuc vu fallback
        // khop theo ma kenh; bang nao thieu cot do van tong hop binh thuong
        // theo Eload.
        if (t.sales_qty_col) needCols.push(t.sales_qty_col);
        if (t.sales_result_col) needCols.push(t.sales_result_col);
        if (t.sales_subtype_col) needCols.push(t.sales_subtype_col);
        const fKqList = url.searchParams.getAll("ket_qua").map((s) => String(s || "").trim());
        const fStList = url.searchParams.getAll("loai_tb").map((s) => String(s || "").trim());
        const kqSet = new Set(), stSet = new Set();
        const tables = await listMonthlyTables(env, t.prefix);
        for (const tbl of tables) {
          if (!tableInRange(tbl, t.prefix, from, to)) continue;
          const cols = (await env.DB.prepare("PRAGMA table_info(" + tbl + ")").all()).results || [];
          const cn = new Set(cols.map((c) => c.name));
          if (!needCols.every((c) => cn.has(c))) { skippedTables.push(tbl); continue; }
          const rows = (await env.DB.prepare("SELECT * FROM " + tbl).all()).results || [];
          const mk = tableMonthKey(tbl);
          for (const r of rows) {
            let e = normE(r[t.sales_eload_col]);
            let pos = posByEload[e];
            // Fallback khop theo ma kenh khi so Eload khong khop (xem
            // /api/sales-overview). Eload van uu tien truoc.
            if (!pos && t.sales_kenh_col && cn.has(t.sales_kenh_col)) {
              const code = normE(r[t.sales_kenh_col]);
              if (code) {
                pos = posByCode[code];
                if (pos) e = normE(pos.so_eload);
              }
            }
            if (!pos) continue;
            const kq = t.sales_result_col ? String(r[t.sales_result_col] == null ? "" : r[t.sales_result_col]).trim() : "";
            const st = t.sales_subtype_col ? String(r[t.sales_subtype_col] == null ? "" : r[t.sales_subtype_col]).trim() : "";
            const rawU = String(r[t.sales_unit_col] == null ? "" : r[t.sales_unit_col]).trim();
            const nu = normU(rawU);
            if (scopeNames && !scopeNames.has(nu)) continue;
            if (ownOnly && e !== meEload) continue;
            if (t.sales_result_col) kqSet.add(kq || "(Trống)");
            if (t.sales_subtype_col) stSet.add(st || "(Trống)");
            if (t.sales_result_col) kqSet.add(kq || "(Trống)");
            if (t.sales_subtype_col) stSet.add(st || "(Trống)");
            if (fKqList.length && !fKqList.includes(kq)) continue;
            if (fStList.length && !fStList.includes(st)) continue;
            let qty = t.sales_qty_col ? toNumber(r[t.sales_qty_col]) : 0;
            if (!qty || qty <= 0) qty = 1;
            // Cung cong thuc doanh thu nhu Dashboard KBH (TNTTTB mau 47
            // cot: tien hoa mang + tien goi; bang cu/SMCS: cot gia).
            // Dieu kien loc cua dashboard nay giu nguyen nhu truoc.
            const revOf = salesRevenueOf(t, r, cn, qty);
            const revenue = revOf === null ? 0 : revOf;
            if (!byMonth[mk]) byMonth[mk] = { subs: 0, revenue: 0 };
            byMonth[mk].subs += qty; byMonth[mk].revenue += revenue;
            if (!byUnit[nu]) byUnit[nu] = { name: rawU || "(Chưa xác định)", subs: 0, revenue: 0 };
            byUnit[nu].subs += qty; byUnit[nu].revenue += revenue;
            if (!byPos[e]) byPos[e] = { subs: 0, revenue: 0 };
            byPos[e].subs += qty; byPos[e].revenue += revenue;
          }
        }
        const by_month = Object.keys(byMonth).sort().map((m) => ({ month: m, subs: byMonth[m].subs, revenue: Math.round(byMonth[m].revenue) }));
        const by_unit = Object.values(byUnit)
          .sort((a, b) => b.revenue - a.revenue)
          .map((u) => ({ name: u.name, subs: u.subs, revenue: Math.round(u.revenue) }));
        const by_pos = Object.keys(byPos).map((e) => {
          const p = posByEload[e];
          return { eload: p.so_eload, ma_kenh: p.ma_kenh, ho_ten: p.ho_ten, don_vi_ten: p.don_vi_ten, subs: byPos[e].subs, revenue: Math.round(byPos[e].revenue) };
        }).sort((a, b) => b.revenue - a.revenue);
        const sortVi = (a, b) => String(a).localeCompare(String(b), "vi");
        return json({ ok: true, type: { code: t.code, name: t.name, kind: salesKind }, by_month, by_unit, by_pos, skipped_tables: skippedTables,
          ket_qua_values: [...kqSet].sort(sortVi), loai_tb_values: [...stSet].sort(sortVi) });
      }
      if (path === "/api/reports/detail" && method === "GET") {
        if (!hasModule(me, "reports")) return err("Tai khoan khong co quyen xem bao cao", 403);
        const from = url.searchParams.get("from") || "0000-01-01";
        const to = url.searchParams.get("to") || "9999-12-31";
        const loai = (url.searchParams.get("loai") || "ALL").toUpperCase();
        const limit = Math.min(Number(url.searchParams.get("limit") || 500), 2000);
        const statusFilter = parseStatusFilter(url.searchParams.get("trang_thai"));
        const dr = await resolveScopeUnit(env, me, isLeaderLike, isPrivileged, url.searchParams.get("don_vi"));
        if (!dr.ok) return err(dr.msg, dr.code);
        const scopeUnit = dr.unit;
        const pr = await resolvePosUser(env, me, isPrivileged, isLeaderLike, url.searchParams.get("diem_ban"));
        if (!pr.ok) return err(pr.msg, pr.code);
        const posUser = pr.pos;
        const out = [];
        const skippedTables = [];
        const legacyTables = [];
        const types = await getDataTypes(env);
        // Bao cao chi tiet (loai = Tat ca) cung chi liet ke giao dich chi tra
        // hoa hong — loai ban hang (SMCS/TNTTTB) khong phai hoa hong chi tra
        // nen khong dua vao, de khop voi bang tong hop (xem aggregateSummary).
        // Loc HHBG thi cong ca HHKK (giong aggregateSummary).
        const srcTypes = types
          .filter((t) => (loai === "ALL" || t.code === loai || (loai === "HHBG" && t.code === "HHKK")) && t.money_col && t.time_col && !t.sales_kind);
        for (const tp of srcTypes) {
          const tables = await listMonthlyTables(env, tp.prefix);
          for (const t of tables) {
            if (!tableInRange(t, tp.prefix, from, to)) continue;
            const mapTables = await mapTablesFor(env, t);
            const runDetailTable = async (src) => {
              const sel = [
                "'" + src.code + "' AS loai",
                (src.subCol || "''") + " AS so_thue_bao",
                (src.eloadCol || "''") + " AS so_eload",
                src.money + " AS so_tien",
                (src.transCol || "''") + " AS ma_giao_dich",
                src.time + " AS thoi_gian",
                (src.statusCol || "''") + " AS trang_thai",
                (src.reasonCol || "''") + " AS nguyen_nhan_loi",
                (src.pkgCol || "''") + " AS ten_goi",
              ];
              let sql =
                "SELECT " + sel.join(", ") + ' FROM "' + t + '" WHERE substr(' + src.time + ", 1, 10) BETWEEN ? AND ?";
              const binds = [from, to];
              if (posUser) { sql += " AND " + src.own; binds.push(...src.ownBinds); }
              else if (scopeUnit != null) {
                if (scopeUnit === 0) { sql += " AND " + src.unmapped; }
                else { sql += " AND " + src.unit; binds.push(...src.unitBinds); }
              }
              else if (!isPrivileged) {
                if (isUnitScoped) { sql += " AND " + src.unit; binds.push(...src.unitBinds); }
                else { sql += " AND " + src.own; binds.push(...src.ownBinds); }
              }
              sql += " ORDER BY thoi_gian DESC LIMIT ?";
              binds.push(limit);
              return env.DB.prepare(sql).bind(...binds).all();
            };
            let res, usedLegacy = false, usedSrc = buildSource(tp, posUser || me, scopeUnit, mapTables);
            try { res = await runDetailTable(usedSrc); }
            catch (e) {
              const legacy = LEGACY_SCHEMAS[tp.code];
              if (!legacy) { skippedTables.push(t); continue; }
              try { usedSrc = buildSource({ ...tp, ...legacy }, posUser || me, scopeUnit, mapTables); res = await runDetailTable(usedSrc); usedLegacy = true; }
              catch (e2) { skippedTables.push(t); continue; }
            }
            if (usedLegacy) legacyTables.push(t);
            const hasStatus = !!usedSrc.statusCol;
            for (const r of res.results || []) {
              if (statusFilter !== "all") {
                if (hasStatus) {
                  if ((isSuccessStatus(r.trang_thai) ? "success" : "fail") !== statusFilter) continue;
                } else if (statusFilter === "fail") continue;
              }
              out.push(r);
            }
          }
        }
        out.sort((a, b) => String(b.thoi_gian || "").localeCompare(String(a.thoi_gian || "")));
        // Hoa hong khuyen khich (HHKK) gop het vao HHBG: khong con nhan HHKK
        // o bao cao — cac dong HHKK doi nhan thanh HHBG (11/11/2026). Bang
        // HHKK va muc import/cau hinh van giu nguyen de anh import du lieu.
        const rows = out.slice(0, limit).map((r) => (r.loai === "HHKK" ? { ...r, loai: "HHBG" } : r));
        return json({ ok: true, rows, skipped_tables: skippedTables, legacy_tables: legacyTables, pos: posUser ? { id: posUser.id, ho_ten: posUser.ho_ten, username: posUser.username } : null });
      }

      // ---- Thong ke dang nhap theo thang (admin & subadmin) ----
      if (path === "/api/login-stats" && method === "GET") {
        if (!isPrivileged) return err("Chi admin/subadmin moi co quyen xem thong ke dang nhap", 403);
        if (!hasModule(me, "loginstats")) return err("Tai khoan khong co quyen su dung module Thong ke dang nhap", 403);
        await ensureLoginLog(env);
        const month = url.searchParams.get("month") || saigonNow().slice(0, 7);
        if (!/^\d{4}-\d{2}$/.test(month)) return err("Thang khong hop le (YYYY-MM)", 422);
        const res = await env.DB.prepare(
          "SELECT user_id, username, ho_ten, COUNT(*) AS so_lan, MAX(thoi_gian) AS lan_gan_nhat FROM dang_nhap_log WHERE substr(thoi_gian, 1, 7) = ? GROUP BY user_id, username, ho_ten ORDER BY so_lan DESC, ho_ten"
        )
          .bind(month)
          .all();
        const rows = res.results || [];
        return json({
          ok: true,
          month,
          rows,
          tong_luot: rows.reduce((a, r) => a + (r.so_lan || 0), 0),
          tong_nguoi: rows.length,
        });
      }

      // ---- Reset so lan dang nhap: xoa log cua 1 user trong thang dang xem ----
      // Nut Reset o bang Thong ke dang nhap. Chi xoa trong thang duoc chon,
      // khong anh huong cac thang khac.
      if (path === "/api/login-stats/reset" && method === "POST") {
        if (!isPrivileged) return err("Chi admin/subadmin moi co quyen reset thong ke dang nhap", 403);
        if (!hasModule(me, "loginstats")) return err("Tai khoan khong co quyen su dung module Thong ke dang nhap", 403);
        await ensureLoginLog(env);
        const b = await readBody(request);
        const userId = Number(b.user_id);
        const month = String(b.month || "");
        if (!userId) return err("Thieu user_id", 422);
        if (!/^\d{4}-\d{2}$/.test(month)) return err("Thang khong hop le (YYYY-MM)", 422);
        const r = await env.DB.prepare("DELETE FROM dang_nhap_log WHERE user_id = ? AND substr(thoi_gian, 1, 7) = ?").bind(userId, month).run();
        return json({ ok: true, deleted: r.meta.changes || 0 });
      }

      // ---- Danh muc goi cuoc ----
      if (path === "/api/packages" && method === "POST") {
        if (!isAdminLike) return err("Chi admin/subadmin moi co quyen them goi cuoc", 403);
        await ensurePackages(env);
        const f = await readPackageForm(request);
        if (!f.ten_goi) return err("Thieu ten goi cuoc", 422);
        if (!GOI_CUOC_CYCLES.includes(f.chu_ky)) return err("Chu ky goi khong hop le (chi nhan 1T, 3T, 6T, 12T, 18T, 24T, 36T)", 422);
        const dup = await env.DB.prepare("SELECT id FROM goi_cuoc WHERE ten_goi = ? AND chu_ky = ?").bind(f.ten_goi, f.chu_ky).first();
        if (dup) return err("Goi cuoc '" + f.ten_goi + "' chu ky " + f.chu_ky + " da ton tai", 409);
        const r = await env.DB.prepare(
          "INSERT INTO goi_cuoc (ten_goi, chu_ky, gia_goi, uu_dai, created_by) VALUES (?, ?, ?, ?, ?)"
        )
          .bind(f.ten_goi, f.chu_ky, f.gia_goi, f.uu_dai, me.username)
          .run();
        const id = r.meta.last_row_id;
        if (f.file) {
          const key = await uploadPackageImage(env, id, f.file);
          // Anh dung chung theo TEN GOI: cap nhat cho moi chu ky cung ten,
          // dong thoi xoa cac anh cu cua ten goi nay khoi R2.
          const olds = await env.DB.prepare("SELECT DISTINCT anh_key FROM goi_cuoc WHERE ten_goi = ? AND anh_key IS NOT NULL").bind(f.ten_goi).all();
          await env.DB.prepare("UPDATE goi_cuoc SET anh_key = ? WHERE ten_goi = ?").bind(key, f.ten_goi).run();
          if (env.ANH) for (const o of olds.results || []) { if (o.anh_key !== key) { try { await env.ANH.delete(o.anh_key); } catch (e) { /* bo qua */ } } }
        } else {
          // Khong tai anh moi: ke thua anh chung cua ten goi neu da co
          const ex = await env.DB.prepare("SELECT anh_key FROM goi_cuoc WHERE ten_goi = ? AND anh_key IS NOT NULL LIMIT 1").bind(f.ten_goi).first();
          if (ex) await env.DB.prepare("UPDATE goi_cuoc SET anh_key = ? WHERE id = ?").bind(ex.anh_key, id).run();
        }
        return json({ ok: true, id });
      }
      const pkgMatch = path.match(/^\/api\/packages\/(\d+)$/);
      if (pkgMatch && method === "PUT") {
        if (!isAdminLike) return err("Chi admin/subadmin moi co quyen sua goi cuoc", 403);
        await ensurePackages(env);
        const id = Number(pkgMatch[1]);
        const cur = await env.DB.prepare("SELECT * FROM goi_cuoc WHERE id = ?").bind(id).first();
        if (!cur) return err("Khong tim thay goi cuoc", 404);
        const f = await readPackageForm(request);
        if (!f.ten_goi) return err("Thieu ten goi cuoc", 422);
        if (!GOI_CUOC_CYCLES.includes(f.chu_ky)) return err("Chu ky goi khong hop le (chi nhan 1T, 3T, 6T, 12T, 18T, 24T, 36T)", 422);
        const dup = await env.DB.prepare("SELECT id FROM goi_cuoc WHERE ten_goi = ? AND chu_ky = ? AND id != ?").bind(f.ten_goi, f.chu_ky, id).first();
        if (dup) return err("Goi cuoc '" + f.ten_goi + "' chu ky " + f.chu_ky + " da ton tai", 409);
        let anhKey = cur.anh_key;
        if (f.file) {
          const key = await uploadPackageImage(env, id, f.file);
          // Anh dung chung theo TEN GOI: chi ap dung khi ten goi khong doi;
          // neu doi ten thi anh moi chi gan cho dong nay.
          if (f.ten_goi === cur.ten_goi) {
            const olds = await env.DB.prepare("SELECT DISTINCT anh_key FROM goi_cuoc WHERE ten_goi = ? AND anh_key IS NOT NULL").bind(f.ten_goi).all();
            await env.DB.prepare("UPDATE goi_cuoc SET anh_key = ? WHERE ten_goi = ?").bind(key, f.ten_goi).run();
            if (env.ANH) for (const o of olds.results || []) { if (o.anh_key !== key) { try { await env.ANH.delete(o.anh_key); } catch (e) { /* bo qua */ } } }
          }
          anhKey = key;
        }
        await env.DB.prepare(
          "UPDATE goi_cuoc SET ten_goi = ?, chu_ky = ?, gia_goi = ?, uu_dai = ?, anh_key = ?, updated_at = ? WHERE id = ?"
        )
          .bind(f.ten_goi, f.chu_ky, f.gia_goi, f.uu_dai, anhKey, saigonNow(), id)
          .run();
        return json({ ok: true, id });
      }
      if (pkgMatch && method === "DELETE") {
        if (!isAdminLike) return err("Chi admin/subadmin moi co quyen xoa goi cuoc", 403);
        await ensurePackages(env);
        const id = Number(pkgMatch[1]);
        const cur = await env.DB.prepare("SELECT anh_key FROM goi_cuoc WHERE id = ?").bind(id).first();
        await env.DB.prepare("DELETE FROM goi_cuoc WHERE id = ?").bind(id).run();
        // Anh dung chung theo ten goi: chi xoa file tren R2 khi khong con
        // dong nao tham chieu toi anh_key nay.
        if (cur && cur.anh_key && env.ANH) {
          const ref = await env.DB.prepare("SELECT COUNT(*) AS n FROM goi_cuoc WHERE anh_key = ?").bind(cur.anh_key).first();
          if (!ref || ref.n === 0) { try { await env.ANH.delete(cur.anh_key); } catch (e) { /* bo qua */ } }
        }
        return json({ ok: true });
      }
      // ---- Admin ghim / bo ghim goi cuoc len top 5 hien thi ----
      const nbMatch = path.match(/^\/api\/packages\/(\d+)\/noi-bat$/);
      if (nbMatch && method === "POST") {
        if (!isAdminLike) return err("Chi admin/subadmin moi co quyen ghim goi cuoc hien thi", 403);
        await ensurePackages(env);
        const id = Number(nbMatch[1]);
        const b = await readBody(request);
        const want = !!b.noi_bat;
        const cur = await env.DB.prepare("SELECT noi_bat FROM goi_cuoc WHERE id = ?").bind(id).first();
        if (!cur) return err("Khong tim thay goi cuoc", 404);
        if (want && !cur.noi_bat) {
          const c = await env.DB.prepare("SELECT COUNT(*) AS n FROM goi_cuoc WHERE noi_bat = 1").first();
          if (c && c.n >= 5) return err("Da du 5 goi cuoc hien thi. Hay bo ghim 1 goi truoc khi ghim goi moi.", 409);
        }
        await env.DB.prepare("UPDATE goi_cuoc SET noi_bat = ?, noi_bat_at = ? WHERE id = ?").bind(want ? 1 : 0, want ? saigonNow() : null, id).run();
        return json({ ok: true, id, noi_bat: want });
      }
      if (path === "/api/packages/import" && method === "POST") {
        if (!isAdminLike) return err("Chi admin/subadmin moi co quyen import danh sach goi cuoc", 403);
        await ensurePackages(env);
        const b = await readBody(request);
        const rows = Array.isArray(b.rows) ? b.rows : [];
        let created = 0, skipped = 0;
        const errors = [];
        for (let i = 0; i < rows.length; i++) {
          const r = rows[i] || {};
          const tenGoi = toText(r.ten_goi);
          const chuKy = toText(r.chu_ky).toUpperCase();
          const giaGoi = Number(r.gia_goi) || 0;
          if (!tenGoi) { skipped++; errors.push({ row: i + 2, reason: "Thieu Ten goi cuoc" }); continue; }
          if (!GOI_CUOC_CYCLES.includes(chuKy)) { skipped++; errors.push({ row: i + 2, reason: "Chu ky khong hop le: " + (r.chu_ky || "") }); continue; }
          const dup = await env.DB.prepare("SELECT id FROM goi_cuoc WHERE ten_goi = ? AND chu_ky = ?").bind(tenGoi, chuKy).first();
          if (dup) { skipped++; errors.push({ row: i + 2, reason: "Goi cuoc da ton tai: " + tenGoi + " (" + chuKy + ")" }); continue; }
          // Dong moi ke thua anh chung cua ten goi neu da co
          const exKey = await env.DB.prepare("SELECT anh_key FROM goi_cuoc WHERE ten_goi = ? AND anh_key IS NOT NULL LIMIT 1").bind(tenGoi).first();
          await env.DB.prepare(
            "INSERT INTO goi_cuoc (ten_goi, chu_ky, gia_goi, uu_dai, anh_key, created_by) VALUES (?, ?, ?, ?, ?, ?)"
          )
            .bind(tenGoi, chuKy, giaGoi, toText(r.uu_dai), exKey ? exKey.anh_key : null, me.username)
            .run();
          created++;
        }
        return json({ ok: true, created, skipped, errors: errors.slice(0, 50) });
      }

      // ---- Cham soc diem ban (admin & Lanh dao don vi) ----
      // ---- Ban do kenh ban: tat ca diem ban co toa do ----
      // Khong gioi han theo cay don vi, nhan su quan ly hay lanh dao phu
      // trach cham soc: bat ky user nao co module "channelmap" cung xem duoc
      // toan bo diem ban co toa do (chi loc hien thi o phia client).
      if (path === "/api/channel-map" && method === "GET") {
        if (!hasModule(me, "channelmap")) return err("Tai khoan khong co quyen xem ban do kenh ban", 403);
        const res = await env.DB.prepare(
          "SELECT u.id, u.ho_ten, u.ma_kenh, u.so_eload, u.so_vi, u.ten_nhan_vien, u.sdt_nhan_vien, u.ma_hrm, u.don_vi_id, d.ten_don_vi AS don_vi_ten, u.loai_kenh, u.lat, u.lng FROM nguoi_dung u LEFT JOIN don_vi d ON d.id = u.don_vi_id WHERE u.role = 'user' AND u.active = 1 AND u.lat IS NOT NULL AND u.lng IS NOT NULL ORDER BY u.ho_ten"
        ).all();
        const pos = res.results || [];
        // So lieu thang hien tai cho tung diem (popup): doanh thu + san luong
        // (monthPosSales, cung quy tac sales-overview) + so ngay cham soc cua
        // NVQL (file CSKBH, dem ngay khac nhau) + so luot cham soc cua lanh
        // dao (bang cham_soc, dem dong). Khong tinh duoc thi van tra danh
        // sach diem de ban do khong vo.
        const thang = saigonNow().slice(0, 7);
        const normE = (s) => String(s == null ? "" : s).trim().toUpperCase().replace(/\s+/g, "");
        let stats = {}, hasCareTable = false;
        try {
          const sales = await monthPosSales(env, thang);
          const careNv = new Map();
          try {
            const rc = await buildCareNvkd(env, [thang], null);
            hasCareTable = (rc.tables || []).length > 0;
            for (const p of (rc.posMap ? [...rc.posMap.values()] : [])) {
              const days = p.days && p.days[thang] ? p.days[thang].size : 0;
              if (p.code) careNv.set("mk:" + p.code, days);
              if (p.eload) careNv.set("el:" + p.eload, days);
            }
          } catch (e) { /* chua co du lieu CSKBH thang nay */ }
          const careLd = new Map();
          try {
            const ldRows = (await env.DB.prepare("SELECT pos_user_id AS pid, COUNT(*) AS n FROM cham_soc WHERE substr(thoi_gian, 1, 7) = ? GROUP BY pos_user_id").bind(thang).all()).results || [];
            for (const r of ldRows) careLd.set(r.pid, r.n);
          } catch (e) { /* chua co bang cham_soc */ }
          for (const p of pos) {
            const e = normE(p.so_eload);
            const s = sales.get(e) || { subs: 0, revenue: 0 };
            const mkCode = normE(p.ma_kenh);
            const nv = (mkCode && careNv.has("mk:" + mkCode)) ? careNv.get("mk:" + mkCode) : (careNv.get("el:" + e) || 0);
            stats[p.id] = { subs: s.subs, revenue: Math.round(s.revenue), care_nv: nv, care_ld: careLd.get(p.id) || 0 };
          }
        } catch (e) { stats = {}; }
        return json({ ok: true, pos, thang, has_care_table: hasCareTable, stats });
      }
      if (path === "/api/care/batches" && method === "GET") {
        if (!canUseCare(me)) return err("Chi Lanh dao don vi moi co quyen su dung module Cham soc diem ban", 403);
        await ensureCareTables(env);
        const counts = "(SELECT COUNT(*) FROM cham_soc c WHERE c.dot_id = d.id) AS so_luot, (SELECT COUNT(DISTINCT c.pos_user_id) FROM cham_soc c WHERE c.dot_id = d.id) AS so_diem";
        let res;
        if (isAdminLike) {
          res = await env.DB.prepare("SELECT d.*, " + counts + " FROM dot_cham_soc d ORDER BY d.id DESC").all();
        } else {
          // Lanh dao chi thay dot do minh tao + dot do admin tao (nguoi tao co role admin hien tai);
          // khong thay dot cua lanh dao khac tao.
          res = await env.DB.prepare("SELECT d.*, " + counts + " FROM dot_cham_soc d LEFT JOIN nguoi_dung u ON u.id = d.nguoi_tao_id WHERE d.nguoi_tao_id = ? OR u.role IN ('admin', 'subadmin') ORDER BY d.id DESC").bind(me.id).all();
        }
        return json({ ok: true, batches: res.results || [] });
      }
      if (path === "/api/care/batches" && method === "POST") {
        if (!canUseCare(me)) return err("Chi Lanh dao don vi moi co quyen su dung module Cham soc diem ban", 403);
        await ensureCareTables(env);
        const b = await readBody(request);
        if (!toText(b.ten_dot)) return err("Thieu ten dot cham soc", 422);
        const r = await env.DB.prepare(
          "INSERT INTO dot_cham_soc (ten_dot, ghi_chu, nguoi_tao_id, nguoi_tao_ten, created_at) VALUES (?, ?, ?, ?, ?)"
        ).bind(toText(b.ten_dot), toText(b.ghi_chu), me.id, me.ho_ten, saigonNow()).run();
        return json({ ok: true, id: r.meta.last_row_id });
      }
      const careBatchMatch = path.match(/^\/api\/care\/batches\/(\d+)$/);
      if (careBatchMatch && method === "DELETE") {
        if (!canUseCare(me)) return err("Chi Lanh dao don vi moi co quyen su dung module Cham soc diem ban", 403);
        await ensureCareTables(env);
        const batch = await env.DB.prepare("SELECT * FROM dot_cham_soc WHERE id = ?").bind(Number(careBatchMatch[1])).first();
        if (!batch) return err("Khong tim thay dot cham soc", 404);
        // Admin xoa duoc dot cua moi user; user thuong chi xoa duoc dot do chinh minh tao.
        if (!isAdminLike && batch.nguoi_tao_id !== me.id) return err("Ban chi duoc xoa dot cham soc do chinh minh tao", 403);
        // Xoa anh R2 cua cac luot cham soc trong dot (co gang het suc, loi thi bo qua),
        // roi xoa luot cham soc va dot.
        if (env.ANH) {
          const keys = await env.DB.prepare("SELECT anh_key FROM cham_soc WHERE dot_id = ? AND anh_key IS NOT NULL").bind(batch.id).all();
          for (const row of (keys.results || [])) { try { await env.ANH.delete(row.anh_key); } catch (e) { /* bo qua */ } }
        }
        const del = await env.DB.prepare("DELETE FROM cham_soc WHERE dot_id = ?").bind(batch.id).run();
        await env.DB.prepare("DELETE FROM dot_cham_soc WHERE id = ?").bind(batch.id).run();
        return json({ ok: true, deleted_records: del.meta ? del.meta.changes : 0 });
      }
      // Diem ban trong ban kinh 20m quanh vi tri thiet bi (khong co vi tri -> khong tra diem nao)
      if (path === "/api/care/nearby" && method === "GET") {
        if (!canUseCare(me)) return err("Chi Lanh dao don vi moi co quyen su dung module Cham soc diem ban", 403);
        await ensureCareTables(env);
        const lat = Number(url.searchParams.get("lat"));
        const lng = Number(url.searchParams.get("lng"));
        if (!isFinite(lat) || !isFinite(lng)) return json({ ok: true, pos: [], reason: "no_location" });
        const base = "SELECT u.id, u.ho_ten, u.ma_kenh, u.lat, u.lng, u.don_vi_id, d.ten_don_vi AS don_vi_ten FROM nguoi_dung u LEFT JOIN don_vi d ON d.id = u.don_vi_id WHERE u.role = 'user' AND u.active = 1 AND u.lat IS NOT NULL AND u.lng IS NOT NULL";
        let rows;
        if (isAdminLike) {
          rows = (await env.DB.prepare(base).all()).results || [];
        } else {
          // Lanh dao chi thay diem ban DUOC GAN cho minh (leader_id = me.id) —
          // khong lay theo cay don vi nua; van loc ban kinh 20m o buoc sau.
          rows = (await env.DB.prepare(base + " AND u.leader_id = ?").bind(me.id).all()).results || [];
          if (!rows.length) return json({ ok: true, pos: [], reason: "no_assigned" });
        }
        // all=1: tra ve TOAN BO diem ban trong pham vi kem khoang cach (phuc vu
        // ban do cham soc) thay vi chi loc trong 20m; mac dinh giu loc 20m.
        const showAllPos = url.searchParams.get("all") === "1";
        const pos = rows
          .map((u) => ({ id: u.id, ho_ten: u.ho_ten, ma_kenh: u.ma_kenh, lat: u.lat, lng: u.lng, don_vi_ten: u.don_vi_ten, khoang_cach_m: Math.round(haversineM(lat, lng, u.lat, u.lng) * 10) / 10 }))
          .filter((u) => showAllPos || u.khoang_cach_m <= 20)
          .sort((a, b) => a.khoang_cach_m - b.khoang_cach_m)
          .slice(0, showAllPos ? 200 : 100);
        return json({ ok: true, pos });
      }
      // Ghi nhan cham soc: bat buoc co anh (anh da dong dau toa do + thoi gian chup o client)
      if (path === "/api/care/records" && method === "POST") {
        if (!canUseCare(me)) return err("Chi Lanh dao don vi moi co quyen su dung module Cham soc diem ban", 403);
        await ensureCareTables(env);
        const ct = request.headers.get("content-type") || "";
        if (!ct.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const dotId = Number(fd.get("dot_id"));
        const posId = Number(fd.get("pos_user_id"));
        const lat = Number(fd.get("lat"));
        const lng = Number(fd.get("lng"));
        const photoTime = toText(fd.get("photo_time"));
        const ghiChu = toText(fd.get("ghi_chu"));
        const yKien = toText(fd.get("y_kien"));
        const file = fd.get("anh");
        if (!dotId || !posId) return err("Thieu dot cham soc hoac diem ban", 422);
        if (!isFinite(lat) || !isFinite(lng)) return err("Thieu vi tri chup anh", 422);
        if (!file || !file.size) return err("Chua co anh diem ban", 422);
        const dot = await env.DB.prepare("SELECT id FROM dot_cham_soc WHERE id = ?").bind(dotId).first();
        if (!dot) return err("Khong tim thay dot cham soc", 404);
        const pos = await env.DB.prepare("SELECT id, ho_ten, don_vi_id, lat, lng, leader_id FROM nguoi_dung WHERE id = ? AND role = 'user'").bind(posId).first();
        if (!pos || pos.lat === null || pos.lng === null) return err("Diem ban khong co toa do khai bao", 422);
        // Lanh dao chi duoc ghi nhan diem ban duoc gan cho minh (khop voi danh
        // sach nearby); admin khong bi gioi han nay.
        if (isLeader && pos.leader_id !== me.id) return err("Diem ban nay khong duoc gan cho ban cham soc", 403);
        const dist = haversineM(lat, lng, pos.lat, pos.lng);
        if (dist > 20) return err("Vi tri chup anh cach diem ban " + (Math.round(dist * 10) / 10) + "m, vuot qua ban kinh 20m cho phep", 403);
        if (!env.ANH) return err("Chua cau hinh R2 Object Storage (chua gan bucket ANH cho Worker)", 501);
        const mime = file.type || "";
        if (!mime.startsWith("image/")) return err("File anh phai la dinh dang anh", 422);
        if (file.size > 10 * 1024 * 1024) return err("Anh vuot qua 10MB", 422);
        const ext = mime === "image/jpeg" ? "jpg" : mime === "image/png" ? "png" : mime === "image/webp" ? "webp" : mime === "image/gif" ? "gif" : "";
        if (!ext) return err("Dinh dang anh khong duoc ho tro (chi nhan jpg, png, webp, gif)", 422);
        const key = "cham-soc/" + posId + "-" + Date.now() + "." + ext;
        await env.ANH.put(key, await file.arrayBuffer(), { httpMetadata: { contentType: mime } });
        const r = await env.DB.prepare(
          "INSERT INTO cham_soc (dot_id, pos_user_id, caregiver_id, caregiver_ten, thoi_gian, lat, lng, khoang_cach_m, anh_key, anh_thoi_gian, ghi_chu, y_kien) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ).bind(dotId, posId, me.id, me.ho_ten, saigonNow(), lat, lng, Math.round(dist * 10) / 10, key, photoTime || null, ghiChu, yKien).run();
        return json({ ok: true, id: r.meta.last_row_id, khoang_cach_m: Math.round(dist * 10) / 10 });
      }
      if (path === "/api/care/records" && method === "GET") {
        if (!canUseCare(me)) return err("Chi Lanh dao don vi moi co quyen su dung module Cham soc diem ban", 403);
        await ensureCareTables(env);
        const dotId = url.searchParams.get("dot_id");
        if (dotId && !isAdminLike) {
          // Chan xem lich su cua dot khong thuoc pham vi nhin thay (dot cua lanh dao khac).
          const batch = await env.DB.prepare("SELECT d.nguoi_tao_id, u.role AS creator_role FROM dot_cham_soc d LEFT JOIN nguoi_dung u ON u.id = d.nguoi_tao_id WHERE d.id = ?").bind(Number(dotId)).first();
          if (batch && batch.nguoi_tao_id !== me.id && batch.creator_role !== "admin" && batch.creator_role !== "subadmin") return err("Ban khong co quyen xem dot cham soc nay", 403);
        }
        const from = url.searchParams.get("from") || "0000-01-01";
        const to = url.searchParams.get("to") || "9999-12-31";
        const limit = Math.min(1000, Number(url.searchParams.get("limit")) || 200);
        const base = "SELECT c.*, p.ho_ten AS pos_ten, p.ma_kenh AS pos_ma, d.ten_don_vi AS don_vi_ten, dt.ten_dot FROM cham_soc c JOIN nguoi_dung p ON p.id = c.pos_user_id LEFT JOIN don_vi d ON d.id = p.don_vi_id LEFT JOIN dot_cham_soc dt ON dt.id = c.dot_id WHERE substr(c.thoi_gian, 1, 10) BETWEEN ? AND ?";
        let sql = base;
        let binds = [from, to];
        if (dotId) { sql += " AND c.dot_id = ?"; binds.push(Number(dotId)); }
        if (isLeader) {
          sql = unitSubtreeCTE() + " " + sql + " AND p.don_vi_id IN (SELECT id FROM subtree)";
          binds = [me.don_vi_id, ...binds];
        }
        sql += " ORDER BY c.thoi_gian DESC LIMIT ?";
        binds.push(limit);
        const res = await env.DB.prepare(sql).bind(...binds).all();
        return json({ ok: true, records: res.results || [] });
      }
      // Xem anh cham soc (xac thuc + dung pham vi; anh khong phuc vu cong khai nhu anh goi cuoc)
      // 26/11/2026, anh Tuan: ai xem duoc bao cao cham soc thi xem duoc anh —
      // pham vi anh = pham vi bao cao (admin/subadmin: toan tinh; lanh dao don
      // vi + Chuyen vien: don vi minh + cay don vi con). Truoc day chi cho
      // nguoi truc tiep cham soc + lanh dao don vi, nen Chuyen vien xem duoc
      // bao cao van bi chan anh (403).
      const careImgMatch = path.match(/^\/api\/care\/records\/(\d+)\/image$/);
      if (careImgMatch && method === "GET") {
        if (!hasModule(me, "care") && !hasModule(me, "reports")) return err("Tai khoan khong co quyen xem anh cham soc", 403);
        if (!isPrivileged && !isLeaderLike) return err("Chi admin/subadmin va Lanh dao don vi moi xem duoc anh cham soc", 403);
        await ensureCareTables(env);
        const rec = await env.DB.prepare("SELECT c.*, p.don_vi_id AS pos_don_vi FROM cham_soc c JOIN nguoi_dung p ON p.id = c.pos_user_id WHERE c.id = ?").bind(Number(careImgMatch[1])).first();
        if (!rec || !rec.anh_key) return err("Khong tim thay anh", 404);
        if (!isPrivileged) {
          let allowed = rec.caregiver_id === me.id;
          if (!allowed && me.don_vi_id) {
            const ok = await env.DB.prepare(unitSubtreeCTE() + " SELECT 1 FROM nguoi_dung WHERE id = ? AND don_vi_id IN (SELECT id FROM subtree)").bind(me.don_vi_id, rec.pos_user_id).first();
            allowed = !!ok;
          }
          if (!allowed) return err("Anh khong thuoc pham vi cua ban", 403);
        }
        if (!env.ANH) return err("Chua cau hinh R2 Object Storage", 501);
        const obj = await env.ANH.get(rec.anh_key);
        if (!obj) return err("Khong tim thay anh", 404);
        const headers = new Headers();
        obj.writeHttpMetadata(headers);
        headers.set("Cache-Control", "private, max-age=3600");
        // Bat buoc phai co header nay thi trinh duyet moi cho trang web (GitHub
        // Pages, Vercel, ...) doc duoc anh tra ve tu Worker — thieu no, fetch
        // se bi chan va bao "Failed to fetch" du Worker van tra anh binh thuong.
        headers.set("Access-Control-Allow-Origin", "*");
        return new Response(obj.body, { headers });
      }
      // ---- Quan ly ho so KH - yeu cau thay SIM (28/11/2026) ----
      // Gui ho so: multipart (form + anh). Bat buoc: SDT 09xxxxxxxx, ten TB,
      // loai giay to (CCCD/HO_CHIEU/VNEID), so giay to, ghi chu ly do, anh
      // phieu + anh mat truoc giay to + anh chan dung; CCCD can them mat sau; anh cam ket khong bat buoc;
      // Khong can OCR nua (bo 01/12/2026): client khong chay quet, server khong chan.
      // Anh ho so khac khong bat buoc; anh loi he thong (toi da 5) bat buoc it nhat 1 anh.
      // Xem danh sach: admin/subadmin toan tinh; lanh dao/Chuyen vien thay cay
      // don vi minh; nhan su khac chi thay ho so do chinh minh gui.
      if (path === "/api/kh-sim" && method === "POST") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen dung module Quan ly ho so KH", 403);
        await ensureKhSimTable(env);
        const ct = request.headers.get("content-type") || "";
        if (!ct.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const soThueBao = toText(fd.get("so_thue_bao")).replace(/\D/g, "");
        const tenThueBao = toText(fd.get("ten_thue_bao"));
        const loaiGiayTo = toText(fd.get("loai_giay_to"));
        const loaiKh = toText(fd.get("loai_kh")) || "KHCN";
        const soGiayTo = toText(fd.get("so_giay_to"));
        const ghiChu = toText(fd.get("ghi_chu"));
        const ocrTrangThai = toText(fd.get("ocr_trang_thai"));
        const ocrSoDoc = toText(fd.get("ocr_so_doc"));
        // So seri SIM: chi giu chu so, phai du 10 so (nguoi nhap co the go kem
        // khoang trang/gach noi). Xac nhan: FormData tra ve "1" khi tich.
        const seriSimCu = toText(fd.get("seri_sim_cu")).replace(/\D/g, "");
        const seriSimMoi = toText(fd.get("seri_sim_moi")).replace(/\D/g, "");
        const xacNhan = fd.get("xac_nhan");
        const esim = fd.get("esim") === "1" ? 1 : 0;
        const latRaw = fd.get("lat");
        const lngRaw = fd.get("lng");
        const lat = (latRaw === null || latRaw === "") ? NaN : Number(latRaw);
        const lng = (lngRaw === null || lngRaw === "") ? NaN : Number(lngRaw);
        if (!/^\d{10}$/.test(soThueBao)) return err("So thue bao phai la 10 chu so", 422);
        if (!tenThueBao) return err("Thieu ten thue bao", 422);
        if (!["CCCD", "HO_CHIEU", "VNEID"].includes(loaiGiayTo)) return err("Loai giay to khong hop le", 422);
        if (!["KHCN", "KHDN"].includes(loaiKh)) return err("Loai KH khong hop le", 422);
        if (!soGiayTo) return err("Thieu so giay to", 422);
        if (!ghiChu) return err("Thieu ghi chu ly do de nghi", 422);
        if (!/^\d{10}$/.test(seriSimCu)) return err("So seri SIM cu phai la 10 chu so", 422);
        if (!/^\d{10}$/.test(seriSimMoi)) return err("So seri SIM moi phai la 10 chu so", 422);
        if (xacNhan !== "1" && xacNhan !== 1 && xacNhan !== true) return err("Can tich xac nhan thong tin khai bao chinh xac truoc khi gui ho so", 422);
        const fPhieu = fd.get("phieu");
        const fTruoc = fd.get("cccd_truoc");
        const fSau = fd.get("cccd_sau");
        const fChanDung = fd.get("chan_dung");
        const fCamKet = fd.get("cam_ket");
        const fPhoiCu = fd.get("phoi_cu");
        const fPhoiMoi = fd.get("phoi_moi");
        const fCcbs = fd.get("ccbs");
        const fKhac = fd.getAll("khac").filter((f) => f && f.size > 0);
        const fLoi = fd.getAll("loi").filter((f) => f && f.size > 0);
        const fDkkd = fd.get("dkkd");
        const fNddTruoc = fd.get("ndd_truoc");
        const fNddSau = fd.get("ndd_sau");
        const fGioiThieu = fd.get("gioi_thieu");
        const fXacNhan = fd.get("xac_nhan_dn");
        if (!fPhieu || !fPhieu.size) return err("Chua co anh phieu yeu cau thay SIM", 422);
        if (!fTruoc || !fTruoc.size) return err("Chua co anh mat truoc giay to", 422);
        if (loaiGiayTo === "CCCD" && (!fSau || !fSau.size)) return err("CCCD/CC gan chip can du anh mat truoc va mat sau", 422);
        if (!fChanDung || !fChanDung.size) return err("Chua co anh chan dung", 422);
        if (!esim && (!fPhoiMoi || !fPhoiMoi.size)) return err("Chua co anh phoi SIM moi", 422);
        if (!fCcbs || !fCcbs.size) return err("Chua co anh chup thong tin thue bao tren CCBS/Employee", 422);
        if (fLoi.length === 0) return err("Chua co anh chup loi he thong", 422);
        if (fLoi.length > 5) return err("Anh chup loi he thong toi da 5 anh", 422);
        if (loaiKh === "KHDN") {
          if (!fDkkd || !fDkkd.size) return err("KHDN can ban scan giay DKKD (PDF)", 422);
          if (!fNddTruoc || !fNddTruoc.size) return err("KHDN can anh mat truoc CCCD cua nguoi dai dien phap luat", 422);
          if (!fNddSau || !fNddSau.size) return err("KHDN can anh mat sau CCCD cua nguoi dai dien phap luat", 422);
        }
        if (fDkkd && fDkkd.size && fDkkd.type !== "application/pdf") return err("Ban scan giay DKKD phai la file PDF", 422);
        // Kiem tra dinh dang/kich thuoc tat ca file TRUOC khi upload (422),
        // tranh truong hop upload do roi moi bao loi.
        const fileChecks = [
          ["phieu", fPhieu, false], ["mat truoc giay to", fTruoc, false],
          ["mat sau giay to", fSau, false], ["chan dung", fChanDung, false], ["cam ket", fCamKet, false],
          ["phoi SIM goc", fPhoiCu, false], ["phoi SIM moi", fPhoiMoi, false], ["anh thong tin thue bao CCBS/Employee", fCcbs, false],
          ...fKhac.map((f, i) => ["ho so khac " + (i + 1), f, true]),
          ...fLoi.map((f, i) => ["anh loi " + (i + 1), f, false]),
          ["giay DKKD", fDkkd, true], ["CCCD NDD mat truoc", fNddTruoc, false], ["CCCD NDD mat sau", fNddSau, false],
          ["giay gioi thieu", fGioiThieu, false], ["phieu xac nhan DN", fXacNhan, false],
        ];
        for (const [slot, f, allowPdf] of fileChecks) {
          const fe = khSimFileError(slot, f, allowPdf);
          if (fe) return err(fe, 422);
        }
        const phieuKey = await putKhSimFile(env, "phieu", fPhieu, false);
        const truocKey = await putKhSimFile(env, "truoc", fTruoc, false);
        const sauKey = (loaiGiayTo === "CCCD" && fSau && fSau.size) ? await putKhSimFile(env, "sau", fSau, false) : null;
        const chanDungKey = (fChanDung && fChanDung.size) ? await putKhSimFile(env, "chandung", fChanDung, false) : null;
        const camKetKey = (fCamKet && fCamKet.size) ? await putKhSimFile(env, "camket", fCamKet, false) : null;
        const phoiCuKey = (fPhoiCu && fPhoiCu.size) ? await putKhSimFile(env, "phoicu", fPhoiCu, false) : null;
        const phoiMoiKey = (fPhoiMoi && fPhoiMoi.size) ? await putKhSimFile(env, "phoimoi", fPhoiMoi, false) : null;
        const ccbsKey = (fCcbs && fCcbs.size) ? await putKhSimFile(env, "ccbs", fCcbs, false) : null;
        const dkkdKey = (fDkkd && fDkkd.size) ? await putKhSimFile(env, "dkkd", fDkkd, true) : null;
        const nddTruocKey = (fNddTruoc && fNddTruoc.size) ? await putKhSimFile(env, "nddtruoc", fNddTruoc, false) : null;
        const nddSauKey = (fNddSau && fNddSau.size) ? await putKhSimFile(env, "nddsau", fNddSau, false) : null;
        const gioiThieuKey = (fGioiThieu && fGioiThieu.size) ? await putKhSimFile(env, "gioithieu", fGioiThieu, false) : null;
        const xacNhanKey = (fXacNhan && fXacNhan.size) ? await putKhSimFile(env, "xacnhan", fXacNhan, false) : null;
        const khacKeys = [];
        for (let i = 0; i < fKhac.length; i++) khacKeys.push(await putKhSimFile(env, "khac" + i, fKhac[i], true));
        const loiKeys = [];
        for (let i = 0; i < fLoi.length; i++) loiKeys.push(await putKhSimFile(env, "loi" + i, fLoi[i], false));
        let donViTen = "";
        if (me.don_vi_id) {
          const dv = await env.DB.prepare("SELECT ten_don_vi FROM don_vi WHERE id = ?").bind(me.don_vi_id).first();
          if (dv) donViTen = dv.ten_don_vi || "";
        }
        const maHrm = me.ma_hrm || me.ma_nhan_vien || "";
        const r = await env.DB.prepare(
          "INSERT INTO kh_sim_requests (so_thue_bao, ten_thue_bao, loai_giay_to, so_giay_to, ghi_chu, phieu_key, cccd_truoc_key, cccd_sau_key, chan_dung_key, cam_ket_key, khac_keys, loi_keys, ocr_trang_thai, ocr_so_doc, lat, lng, created_by, created_by_ten, don_vi_id, ma_hrm, don_vi_ten, created_at, updated_at, seri_sim_cu, seri_sim_moi, phoi_cu_key, phoi_moi_key, ccbs_key, xac_nhan, esim, loai_kh, dkkd_key, ndd_truoc_key, ndd_sau_key, gioi_thieu_key, xac_nhan_key) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
        ).bind(soThueBao, tenThueBao, loaiGiayTo, soGiayTo, ghiChu, phieuKey, truocKey, sauKey, chanDungKey, camKetKey, JSON.stringify(khacKeys), JSON.stringify(loiKeys), ocrTrangThai, ocrSoDoc, isFinite(lat) ? lat : null, isFinite(lng) ? lng : null, me.id, me.ho_ten, me.don_vi_id || null, maHrm, donViTen, saigonNow(), saigonNow(), seriSimCu, seriSimMoi, phoiCuKey, phoiMoiKey, ccbsKey, 1, esim, loaiKh, dkkdKey, nddTruocKey, nddSauKey, gioiThieuKey, xacNhanKey).run();
        notifyKhNew(env, ctx, { title: "📁 Hồ sơ KH mới: thay SIM", body: (me.ho_ten || "NVKD") + " vừa gửi phiếu thay SIM — " + soThueBao, url: "/?panel=panel-kh-sim", creatorId: me.id });
        return json({ ok: true, id: r.meta.last_row_id });
      }
      if (path === "/api/kh-sim" && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhSimTable(env);
        const limit = Math.min(200, Number(url.searchParams.get("limit")) || 100);
        let sql = "SELECT k.id, k.so_thue_bao, k.ten_thue_bao, k.loai_giay_to, k.so_giay_to, k.ghi_chu, k.ocr_trang_thai, k.ocr_so_doc, k.seri_sim_cu, k.seri_sim_moi, k.xac_nhan, k.created_by, k.created_by_ten, k.don_vi_id, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten, k.created_at, k.updated_at, k.needs_update, k.trang_thai, k.ket_qua_xu_ly, k.yeu_cau_ghi_chu, k.qr_esim_key, k.loai_kh FROM kh_sim_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id)";
        let binds = [];
        if (!isPrivileged && !isLeaderLike) {
          sql += " WHERE k.created_by = ?";
          binds = [me.id];
        } else if (!isPrivileged && isLeaderLike) {
          // Ho so do admin tao (don_vi_id NULL = toan tinh) thi lanh dao nao
          // cung thay; ho so cua nhan su thi chi lanh dao cua cay don vi do thay.
          sql = unitSubtreeCTE() + " " + sql + " WHERE (k.don_vi_id IS NULL OR k.don_vi_id IN (SELECT id FROM subtree))";
          binds = [me.don_vi_id];
        }
        sql += " ORDER BY k.id DESC LIMIT ?";
        binds.push(limit);
        const res = await env.DB.prepare(sql).bind(...binds).all();
        return json({ ok: true, rows: res.results || [] });
      }
      const khSimMatch = path.match(/^\/api\/kh-sim\/(\d+)$/);
      if (khSimMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhSimTable(env);
        const rec = await env.DB.prepare("SELECT k.id, k.so_thue_bao, k.ten_thue_bao, k.loai_giay_to, k.so_giay_to, k.ghi_chu, k.phieu_key, k.cccd_truoc_key, k.cccd_sau_key, k.chan_dung_key, k.cam_ket_key, k.khac_keys, k.loi_keys, k.ocr_trang_thai, k.ocr_so_doc, k.lat, k.lng, k.created_by, k.created_by_ten, k.don_vi_id, k.created_at, k.updated_at, k.seri_sim_cu, k.seri_sim_moi, k.phoi_cu_key, k.phoi_moi_key, k.ccbs_key, k.xac_nhan, k.needs_update, k.esim, k.trang_thai, k.ket_qua_xu_ly, k.yeu_cau_ghi_chu, k.qr_esim_key, k.loai_kh, k.dkkd_key, k.ndd_truoc_key, k.ndd_sau_key, k.gioi_thieu_key, k.xac_nhan_key, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten FROM kh_sim_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id) WHERE k.id = ?").bind(Number(khSimMatch[1])).first();
        if (!rec) return err("Khong tim thay ho so", 404);
        if (!isPrivileged) {
          let allowed = rec.created_by === me.id;
          if (!allowed && isLeaderLike && me.don_vi_id) {
            const ok = await env.DB.prepare(unitSubtreeCTE() + " SELECT 1 FROM kh_sim_requests WHERE id = ? AND (don_vi_id IS NULL OR don_vi_id IN (SELECT id FROM subtree))").bind(me.don_vi_id, rec.id).first();
            allowed = !!ok;
          }
          if (!allowed) return err("Ho so khong thuoc pham vi cua ban", 403);
        }
        return json({ ok: true, row: rec });
      }
      // Yeu cau nguoi gui cap nhat lai ho so: admin/subadmin hoac tai khoan
      // duoc tick "Duyet muc Quan ly ho so KH"; pham vi xem nhu chi tiet.
      const khSimReqMatch = path.match(/^\/api\/kh-sim\/(\d+)\/yeu-cau-cap-nhat$/);
      if (khSimReqMatch && method === "POST") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen dung module Quan ly ho so KH", 403);
        if (!isAdminLike && !me.can_duyet_khoso) return err("Chi admin hoac tai khoan duoc duyet moi duoc yeu cau cap nhat ho so", 403);
        await ensureKhSimTable(env);
        const rec = await env.DB.prepare("SELECT k.id, k.so_thue_bao, k.ten_thue_bao, k.loai_giay_to, k.so_giay_to, k.ghi_chu, k.phieu_key, k.cccd_truoc_key, k.cccd_sau_key, k.chan_dung_key, k.cam_ket_key, k.khac_keys, k.loi_keys, k.ocr_trang_thai, k.ocr_so_doc, k.lat, k.lng, k.created_by, k.created_by_ten, k.don_vi_id, k.created_at, k.updated_at, k.seri_sim_cu, k.seri_sim_moi, k.phoi_cu_key, k.phoi_moi_key, k.ccbs_key, k.xac_nhan, k.needs_update, k.esim, k.trang_thai, k.ket_qua_xu_ly, k.yeu_cau_ghi_chu, k.qr_esim_key, k.loai_kh, k.dkkd_key, k.ndd_truoc_key, k.ndd_sau_key, k.gioi_thieu_key, k.xac_nhan_key, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten FROM kh_sim_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id) WHERE k.id = ?").bind(Number(khSimReqMatch[1])).first();
        if (!rec) return err("Khong tim thay ho so", 404);
        if (!isPrivileged) {
          let allowed = rec.created_by === me.id;
          if (!allowed && isLeaderLike && me.don_vi_id) {
            const ok = await env.DB.prepare(unitSubtreeCTE() + " SELECT 1 FROM kh_sim_requests WHERE id = ? AND (don_vi_id IS NULL OR don_vi_id IN (SELECT id FROM subtree))").bind(me.don_vi_id, rec.id).first();
            allowed = !!ok;
          }
          if (!allowed) return err("Ho so khong thuoc pham vi cua ban", 403);
        }
        if (rec.trang_thai === "DA_XU_LY") return err("Ho so da duoc xu ly, khong the yeu cau cap nhat lai", 422);
        let body = {};
        try { body = await request.json(); } catch (e) { /* bo qua */ }
        const ghiChu = toText(body.ghi_chu);
        if (!ghiChu) return err("Bat buoc nhap noi dung yeu cau cap nhat lai ho so", 422);
        await env.DB.prepare("UPDATE kh_sim_requests SET needs_update = 1, yeu_cau_ghi_chu = ?, updated_at = ? WHERE id = ?").bind(ghiChu, saigonNow(), rec.id).run();
        return json({ ok: true });
      }
      // Xu ly ho so thay SIM (giong cap lai so): chi admin/subadmin hoac
      // tai khoan duoc tick "Duyet muc Quan ly ho so KH"; bat buoc nhap
      // ket qua; chi xu ly duoc ho so dang cho xu ly (chua bi yeu cau
      // cap nhat, chua xu ly xong).
      const khSimXuLyMatch = path.match(/^\/api\/kh-sim\/(\d+)\/xu-ly$/);
      if (khSimXuLyMatch && method === "POST") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        if (!isAdminLike && !me.can_duyet_khoso) return err("Chi admin hoac tai khoan duoc duyet moi duoc xu ly ho so", 403);
        await ensureKhSimTable(env);
        const rec = await env.DB.prepare("SELECT k.id, k.so_thue_bao, k.ten_thue_bao, k.loai_giay_to, k.so_giay_to, k.ghi_chu, k.phieu_key, k.cccd_truoc_key, k.cccd_sau_key, k.chan_dung_key, k.cam_ket_key, k.khac_keys, k.loi_keys, k.ocr_trang_thai, k.ocr_so_doc, k.lat, k.lng, k.created_by, k.created_by_ten, k.don_vi_id, k.created_at, k.updated_at, k.seri_sim_cu, k.seri_sim_moi, k.phoi_cu_key, k.phoi_moi_key, k.ccbs_key, k.xac_nhan, k.needs_update, k.esim, k.trang_thai, k.ket_qua_xu_ly, k.yeu_cau_ghi_chu, k.qr_esim_key, k.loai_kh, k.dkkd_key, k.ndd_truoc_key, k.ndd_sau_key, k.gioi_thieu_key, k.xac_nhan_key, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten FROM kh_sim_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id) WHERE k.id = ?").bind(Number(khSimXuLyMatch[1])).first();
        if (!rec) return err("Khong tim thay ho so", 404);
        if (!isPrivileged) {
          let allowed = rec.created_by === me.id;
          if (!allowed && isLeaderLike && me.don_vi_id) {
            const ok = await env.DB.prepare(unitSubtreeCTE() + " SELECT 1 FROM kh_sim_requests WHERE id = ? AND (don_vi_id IS NULL OR don_vi_id IN (SELECT id FROM subtree))").bind(me.don_vi_id, rec.id).first();
            allowed = !!ok;
          }
          if (!allowed) return err("Ho so khong thuoc pham vi cua ban", 403);
        }
        if (rec.trang_thai !== "CHO_XU_LY" || rec.needs_update) return err("Chi xu ly duoc ho so dang cho xu ly", 422);
        const ct = request.headers.get("content-type") || "";
        let ketQua = "", fQr = null;
        if (ct.includes("multipart/form-data")) {
          const fd = await request.formData();
          ketQua = toText(fd.get("ket_qua"));
          const f = fd.get("qr_esim");
          if (f && typeof f === "object" && f.size > 0) fQr = f;
        } else {
          let body = {};
          try { body = await request.json(); } catch (e) { /* bo qua */ }
          ketQua = toText(body.ket_qua);
        }
        if (!ketQua) return err("Bat buoc nhap noi dung ket qua da xu ly", 422);
        if (rec.esim && !fQr) return err("Ho so ESIM bat buoc phai co anh ma QR Code ESIM", 422);
        if (fQr) {
          const qerr = khSimFileError("qr_esim", fQr);
          if (qerr) return err(qerr, 422);
        }
        let qrKey = null;
        if (fQr) qrKey = await putKhSimFile(env, "qr_esim", fQr);
        await env.DB.prepare("UPDATE kh_sim_requests SET trang_thai = 'DA_XU_LY', ket_qua_xu_ly = ?, qr_esim_key = ?, updated_at = ? WHERE id = ?").bind(ketQua, qrKey, saigonNow(), rec.id).run();
        return json({ ok: true });
      }
      // Sua ho so da duoc yeu cau cap nhat lai: chi nguoi gui hoac admin/
      // subadmin; file nao gui lai thi thay file cu (xoa file cu tren R2),
      // khong gui lai thi giu nguyen; sua xong thi het yeu cau cap nhat.
      if (khSimMatch && method === "PUT") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen dung module Quan ly ho so KH", 403);
        await ensureKhSimTable(env);
        const rec = await env.DB.prepare("SELECT k.id, k.so_thue_bao, k.ten_thue_bao, k.loai_giay_to, k.so_giay_to, k.ghi_chu, k.phieu_key, k.cccd_truoc_key, k.cccd_sau_key, k.chan_dung_key, k.cam_ket_key, k.khac_keys, k.loi_keys, k.ocr_trang_thai, k.ocr_so_doc, k.lat, k.lng, k.created_by, k.created_by_ten, k.don_vi_id, k.created_at, k.updated_at, k.seri_sim_cu, k.seri_sim_moi, k.phoi_cu_key, k.phoi_moi_key, k.ccbs_key, k.xac_nhan, k.needs_update, k.esim, k.trang_thai, k.ket_qua_xu_ly, k.yeu_cau_ghi_chu, k.qr_esim_key, k.loai_kh, k.dkkd_key, k.ndd_truoc_key, k.ndd_sau_key, k.gioi_thieu_key, k.xac_nhan_key, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten FROM kh_sim_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id) WHERE k.id = ?").bind(Number(khSimMatch[1])).first();
        if (!rec) return err("Khong tim thay ho so", 404);
        if (!isAdminLike && rec.created_by !== me.id) return err("Chi nguoi gui ho so hoac admin moi duoc sua", 403);
        if (!rec.needs_update) return err("Ho so chua duoc yeu cau cap nhat lai", 422);
        const ct2 = request.headers.get("content-type") || "";
        if (!ct2.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const soThueBao = toText(fd.get("so_thue_bao")).replace(/\D/g, "");
        const tenThueBao = toText(fd.get("ten_thue_bao"));
        const loaiGiayTo = toText(fd.get("loai_giay_to"));
        const soGiayTo = toText(fd.get("so_giay_to"));
        const ghiChu = toText(fd.get("ghi_chu"));
        const ocrTrangThai = toText(fd.get("ocr_trang_thai"));
        const ocrSoDoc = toText(fd.get("ocr_so_doc"));
        const seriSimCu = toText(fd.get("seri_sim_cu")).replace(/\D/g, "");
        const seriSimMoi = toText(fd.get("seri_sim_moi")).replace(/\D/g, "");
        const xacNhan = fd.get("xac_nhan");
        const esim = fd.get("esim") === "1" ? 1 : 0;
        const latRaw = fd.get("lat");
        const lngRaw = fd.get("lng");
        const lat = (latRaw === null || latRaw === "") ? NaN : Number(latRaw);
        const lng = (lngRaw === null || lngRaw === "") ? NaN : Number(lngRaw);
        if (!/^\d{10}$/.test(soThueBao)) return err("So thue bao phai la 10 chu so", 422);
        if (!tenThueBao) return err("Thieu ten thue bao", 422);
        if (!["CCCD", "HO_CHIEU", "VNEID"].includes(loaiGiayTo)) return err("Loai giay to khong hop le", 422);
        if (!soGiayTo) return err("Thieu so giay to", 422);
        if (!ghiChu) return err("Thieu ghi chu ly do de nghi", 422);
        if (!/^\d{10}$/.test(seriSimCu)) return err("So seri SIM cu phai la 10 chu so", 422);
        if (!/^\d{10}$/.test(seriSimMoi)) return err("So seri SIM moi phai la 10 chu so", 422);
        if (xacNhan !== "1" && xacNhan !== 1 && xacNhan !== true) return err("Can tich xac nhan thong tin khai bao chinh xac truoc khi gui ho so", 422);
        const fPhieu = fd.get("phieu");
        const fTruoc = fd.get("cccd_truoc");
        const fSau = fd.get("cccd_sau");
        const fChanDung = fd.get("chan_dung");
        const fCamKet = fd.get("cam_ket");
        const fPhoiCu = fd.get("phoi_cu");
        const fPhoiMoi = fd.get("phoi_moi");
        const fCcbs = fd.get("ccbs");
        const fKhac = fd.getAll("khac").filter((f) => f && f.size > 0);
        const fLoi = fd.getAll("loi").filter((f) => f && f.size > 0);
        const loaiKh = toText(fd.get("loai_kh")) || "KHCN";
        const fDkkd = fd.get("dkkd");
        const fNddTruoc = fd.get("ndd_truoc");
        const fNddSau = fd.get("ndd_sau");
        const fGioiThieu = fd.get("gioi_thieu");
        const fXacNhan = fd.get("xac_nhan_dn");
        const hasNew = (f) => !!(f && f.size);
        const oldKhac = (() => { try { return JSON.parse(rec.khac_keys || "[]"); } catch (e) { return []; } })();
        const oldLoi = (() => { try { return JSON.parse(rec.loi_keys || "[]"); } catch (e) { return []; } })();
        if (!hasNew(fPhieu) && !rec.phieu_key) return err("Chua co anh phieu yeu cau thay SIM", 422);
        if (!hasNew(fTruoc) && !rec.cccd_truoc_key) return err("Chua co anh mat truoc giay to", 422);
        if (loaiGiayTo === "CCCD" && !hasNew(fSau) && !rec.cccd_sau_key) return err("CCCD/CC gan chip can du anh mat truoc va mat sau", 422);
        if (!hasNew(fChanDung) && !rec.chan_dung_key) return err("Chua co anh chan dung", 422);
        if (!esim && !hasNew(fPhoiMoi) && !rec.phoi_moi_key) return err("Chua co anh phoi SIM moi", 422);
        if (!hasNew(fCcbs) && !rec.ccbs_key) return err("Chua co anh chup thong tin thue bao tren CCBS/Employee", 422);
        if ((fLoi.length ? fLoi.length : oldLoi.length) === 0) return err("Chua co anh chup loi he thong", 422);
        if (fLoi.length > 5) return err("Anh chup loi he thong toi da 5 anh", 422);
        if (!["KHCN", "KHDN"].includes(loaiKh)) return err("Loai KH khong hop le", 422);
        if (loaiKh === "KHDN") {
          if (!hasNew(fDkkd) && !rec.dkkd_key) return err("KHDN can ban scan giay DKKD (PDF)", 422);
          if (!hasNew(fNddTruoc) && !rec.ndd_truoc_key) return err("KHDN can anh mat truoc CCCD cua nguoi dai dien phap luat", 422);
          if (!hasNew(fNddSau) && !rec.ndd_sau_key) return err("KHDN can anh mat sau CCCD cua nguoi dai dien phap luat", 422);
        }
        if (fDkkd && fDkkd.size && fDkkd.type !== "application/pdf") return err("Ban scan giay DKKD phai la file PDF", 422);
        const fileChecks = [
          ["phieu", fPhieu, false], ["mat truoc giay to", fTruoc, false],
          ["mat sau giay to", fSau, false], ["chan dung", fChanDung, false], ["cam ket", fCamKet, false],
          ["phoi SIM goc", fPhoiCu, false], ["phoi SIM moi", fPhoiMoi, false], ["anh thong tin thue bao CCBS/Employee", fCcbs, false],
          ...fKhac.map((f, i) => ["ho so khac " + (i + 1), f, true]),
          ...fLoi.map((f, i) => ["anh loi " + (i + 1), f, false]),
          ["giay DKKD", fDkkd, true], ["CCCD NDD mat truoc", fNddTruoc, false], ["CCCD NDD mat sau", fNddSau, false],
          ["giay gioi thieu", fGioiThieu, false], ["phieu xac nhan DN", fXacNhan, false],
        ];
        for (const [slot, f, allowPdf] of fileChecks) {
          const fe = khSimFileError(slot, f, allowPdf);
          if (fe) return err(fe, 422);
        }
        const delOld = async (k) => { if (k && env.ANH) { try { await env.ANH.delete(k); } catch (e) { /* bo qua */ } } };
        const replaceKey = async (slot, f, allowPdf, oldKey) => {
          if (!hasNew(f)) return oldKey;
          const k = await putKhSimFile(env, slot, f, allowPdf);
          await delOld(oldKey);
          return k;
        };
        const phieuKey = await replaceKey("phieu", fPhieu, false, rec.phieu_key);
        const truocKey = await replaceKey("truoc", fTruoc, false, rec.cccd_truoc_key);
        let sauKey = rec.cccd_sau_key;
        if (loaiGiayTo !== "CCCD") { sauKey = null; await delOld(rec.cccd_sau_key); }
        else sauKey = await replaceKey("sau", fSau, false, rec.cccd_sau_key);
        const chanDungKey = await replaceKey("chandung", fChanDung, false, rec.chan_dung_key);
        const camKetKey = await replaceKey("camket", fCamKet, false, rec.cam_ket_key);
        const phoiCuKey = await replaceKey("phoicu", fPhoiCu, false, rec.phoi_cu_key);
        const ccbsKey = await replaceKey("ccbs", fCcbs, false, rec.ccbs_key);
        let phoiMoiKey = rec.phoi_moi_key;
        if (esim) { phoiMoiKey = null; await delOld(rec.phoi_moi_key); }
        else phoiMoiKey = await replaceKey("phoimoi", fPhoiMoi, false, rec.phoi_moi_key);
        let dkkdKey = rec.dkkd_key, nddTruocKey = rec.ndd_truoc_key, nddSauKey = rec.ndd_sau_key, gioiThieuKey = rec.gioi_thieu_key, xacNhanKey = rec.xac_nhan_key;
        if (loaiKh !== "KHDN") {
          for (const kk of [dkkdKey, nddTruocKey, nddSauKey, gioiThieuKey, xacNhanKey]) await delOld(kk);
          dkkdKey = nddTruocKey = nddSauKey = gioiThieuKey = xacNhanKey = null;
        } else {
          dkkdKey = await replaceKey("dkkd", fDkkd, true, rec.dkkd_key);
          nddTruocKey = await replaceKey("nddtruoc", fNddTruoc, false, rec.ndd_truoc_key);
          nddSauKey = await replaceKey("nddsau", fNddSau, false, rec.ndd_sau_key);
          gioiThieuKey = await replaceKey("gioithieu", fGioiThieu, false, rec.gioi_thieu_key);
          xacNhanKey = await replaceKey("xacnhan", fXacNhan, false, rec.xac_nhan_key);
        }
        let khacKeys = oldKhac, loiKeys = oldLoi;
        if (fKhac.length) { for (const k of oldKhac) await delOld(k); khacKeys = []; for (let i = 0; i < fKhac.length; i++) khacKeys.push(await putKhSimFile(env, "khac" + i, fKhac[i], true)); }
        if (fLoi.length) { for (const k of oldLoi) await delOld(k); loiKeys = []; for (let i = 0; i < fLoi.length; i++) loiKeys.push(await putKhSimFile(env, "loi" + i, fLoi[i], false)); }
        await env.DB.prepare(
          "UPDATE kh_sim_requests SET so_thue_bao = ?, ten_thue_bao = ?, loai_giay_to = ?, so_giay_to = ?, ghi_chu = ?, phieu_key = ?, cccd_truoc_key = ?, cccd_sau_key = ?, chan_dung_key = ?, cam_ket_key = ?, khac_keys = ?, loi_keys = ?, ocr_trang_thai = ?, ocr_so_doc = ?, lat = ?, lng = ?, seri_sim_cu = ?, seri_sim_moi = ?, phoi_cu_key = ?, phoi_moi_key = ?, ccbs_key = ?, loai_kh = ?, dkkd_key = ?, ndd_truoc_key = ?, ndd_sau_key = ?, gioi_thieu_key = ?, xac_nhan_key = ?, updated_at = ?, xac_nhan = 1, needs_update = 0, yeu_cau_ghi_chu = NULL, esim = ? WHERE id = ?"
        ).bind(soThueBao, tenThueBao, loaiGiayTo, soGiayTo, ghiChu, phieuKey, truocKey, sauKey, chanDungKey, camKetKey, JSON.stringify(khacKeys), JSON.stringify(loiKeys), ocrTrangThai, ocrSoDoc, isFinite(lat) ? lat : rec.lat, isFinite(lng) ? lng : rec.lng, seriSimCu, seriSimMoi, phoiCuKey, phoiMoiKey, ccbsKey, loaiKh, dkkdKey, nddTruocKey, nddSauKey, gioiThieuKey, xacNhanKey, saigonNow(), esim, rec.id).run();
        return json({ ok: true, id: rec.id });
      }
      // Xem file dinh kem cua ho so (anh/PDF) theo slot, dung pham vi xem chi tiet.
      const khSimFileMatch = path.match(/^\/api\/kh-sim\/(\d+)\/file$/);
      const khSimMauMatch = path.match(/^\/api\/kh-sim\/mau\/([a-z]+)$/);
      if (khSimFileMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhSimTable(env);
        const rec = await env.DB.prepare("SELECT k.id, k.so_thue_bao, k.ten_thue_bao, k.loai_giay_to, k.so_giay_to, k.ghi_chu, k.phieu_key, k.cccd_truoc_key, k.cccd_sau_key, k.chan_dung_key, k.cam_ket_key, k.khac_keys, k.loi_keys, k.ocr_trang_thai, k.ocr_so_doc, k.lat, k.lng, k.created_by, k.created_by_ten, k.don_vi_id, k.created_at, k.updated_at, k.seri_sim_cu, k.seri_sim_moi, k.phoi_cu_key, k.phoi_moi_key, k.ccbs_key, k.xac_nhan, k.needs_update, k.esim, k.trang_thai, k.ket_qua_xu_ly, k.yeu_cau_ghi_chu, k.qr_esim_key, k.loai_kh, k.dkkd_key, k.ndd_truoc_key, k.ndd_sau_key, k.gioi_thieu_key, k.xac_nhan_key, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten FROM kh_sim_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id) WHERE k.id = ?").bind(Number(khSimFileMatch[1])).first();
        if (!rec) return err("Khong tim thay ho so", 404);
        if (!isPrivileged) {
          let allowed = rec.created_by === me.id;
          if (!allowed && isLeaderLike && me.don_vi_id) {
            const ok = await env.DB.prepare(unitSubtreeCTE() + " SELECT 1 FROM kh_sim_requests WHERE id = ? AND (don_vi_id IS NULL OR don_vi_id IN (SELECT id FROM subtree))").bind(me.don_vi_id, rec.id).first();
            allowed = !!ok;
          }
          if (!allowed) return err("Ho so khong thuoc pham vi cua ban", 403);
        }
        const slot = url.searchParams.get("slot") || "";
        const idx = Number(url.searchParams.get("idx") || 0);
        let key = null;
        if (slot === "phieu") key = rec.phieu_key;
        else if (slot === "truoc") key = rec.cccd_truoc_key;
        else if (slot === "sau") key = rec.cccd_sau_key;
        else if (slot === "chandung") key = rec.chan_dung_key;
        else if (slot === "camket") key = rec.cam_ket_key;
        else if (slot === "phoi_cu") key = rec.phoi_cu_key;
        else if (slot === "phoi_moi") key = rec.phoi_moi_key;
        else if (slot === "ccbs") key = rec.ccbs_key;
        else if (slot === "qr_esim") key = rec.qr_esim_key;
        else if (slot === "dkkd") key = rec.dkkd_key;
        else if (slot === "ndd_truoc") key = rec.ndd_truoc_key;
        else if (slot === "ndd_sau") key = rec.ndd_sau_key;
        else if (slot === "gioi_thieu") key = rec.gioi_thieu_key;
        else if (slot === "xac_nhan") key = rec.xac_nhan_key;
        else if (slot === "khac") { try { key = (JSON.parse(rec.khac_keys || "[]"))[idx] || null; } catch (e) { key = null; } }
        else if (slot === "loi") { try { key = (JSON.parse(rec.loi_keys || "[]"))[idx] || null; } catch (e) { key = null; } }
        if (!key) return err("Khong tim thay file", 404);
        if (!env.ANH) return err("Chua cau hinh R2 Object Storage", 501);
        const obj = await env.ANH.get(key);
        if (!obj) return err("Khong tim thay file", 404);
        const headers = new Headers();
        obj.writeHttpMetadata(headers);
        headers.set("Cache-Control", "no-store");
        headers.set("Access-Control-Allow-Origin", "*");
        return new Response(obj.body, { headers });
      }

      if (khSimMauMatch && method === "POST") {
        if (!isAdminLike) return err("Chi admin moi duoc upload mau phieu", 403);
        if (!["phieu", "camket", "gioithieu", "xacnhan"].includes(khSimMauMatch[1])) return err("Loai mau khong hop le", 422);
        await ensureKhSimMauTable(env);
        const ct = request.headers.get("content-type") || "";
        if (!ct.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const f = fd.get("mau");
        if (!f || !f.size) return err("Chua chon file mau", 422);
        const mExt = String(f.name || "").split(".").pop().toLowerCase();
        const mOk = f.type === "application/pdf" || f.type === "application/vnd.openxmlformats-officedocument.wordprocessingml.document" || f.type === "application/msword" || mExt === "pdf" || mExt === "docx" || mExt === "doc";
        if (!mOk) return err("Mau phieu chi nhan file PDF hoac Docx", 422);
        if (f.size > 10 * 1024 * 1024) return err("File mau vuot qua 10MB", 422);
        const key = await putKhSimMau(env, khSimMauMatch[1], f);
        const old = await env.DB.prepare("SELECT r2_key FROM kh_sim_templates WHERE loai = ?").bind(khSimMauMatch[1]).first();
        if (old && old.r2_key && old.r2_key !== key && env.ANH) { try { await env.ANH.delete(old.r2_key); } catch (e) { /* bo qua */ } }
        await env.DB.prepare("INSERT INTO kh_sim_templates (loai, r2_key, ten_file, mime, updated_by, updated_at) VALUES (?,?,?,?,?,?) ON CONFLICT(loai) DO UPDATE SET r2_key = excluded.r2_key, ten_file = excluded.ten_file, mime = excluded.mime, updated_by = excluded.updated_by, updated_at = excluded.updated_at").bind(khSimMauMatch[1], key, f.name || "", f.type || "", me.id, saigonNow()).run();
        return json({ ok: true, ten_file: f.name || "" });
      }
      if (path === "/api/kh-sim/mau" && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhSimMauTable(env);
        const res = await env.DB.prepare("SELECT loai, ten_file, updated_at FROM kh_sim_templates").all();
        const out = { phieu: null, camket: null, gioithieu: null, xacnhan: null };
        for (const r of (res.results || [])) out[r.loai] = { ten_file: r.ten_file || "", updated_at: r.updated_at || "" };
        return json({ ok: true, mau: out });
      }
      if (khSimMauMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        if (!["phieu", "camket", "gioithieu", "xacnhan"].includes(khSimMauMatch[1])) return err("Loai mau khong hop le", 422);
        await ensureKhSimMauTable(env);
        const tpl = await env.DB.prepare("SELECT r2_key, ten_file, mime FROM kh_sim_templates WHERE loai = ?").bind(khSimMauMatch[1]).first();
        if (!tpl || !tpl.r2_key) return err("Chua co mau phieu nay — vui long lien he admin de upload mau", 404);
        if (!env.ANH) return err("Chua cau hinh R2 Object Storage", 501);
        const obj = await env.ANH.get(tpl.r2_key);
        if (!obj) return err("Khong tim thay file mau", 404);
        const headers = new Headers();
        obj.writeHttpMetadata(headers);
        headers.set("Cache-Control", "no-store");
        headers.set("Access-Control-Allow-Origin", "*");
        headers.set("Content-Disposition", 'attachment; filename="' + String(tpl.ten_file || "mau").replace(/"/g, "") + '"');
        return new Response(obj.body, { headers });
      }
      // ---- Quan ly ho so KH - yeu cau cap lai so di dong ----
      const kcMatch = path.match(/^\/api\/kh-caplai\/(\d+)$/);
      const kcReqMatch = path.match(/^\/api\/kh-caplai\/(\d+)\/yeu-cau-cap-nhat$/);
      const kcXuLyMatch = path.match(/^\/api\/kh-caplai\/(\d+)\/xu-ly$/);
      const kcFileMatch = path.match(/^\/api\/kh-caplai\/(\d+)\/file$/);
      const kcMauMatch = path.match(/^\/api\/kh-caplai\/mau\/([a-z]+)$/);
      // Pham vi xem chi tiet cap lai so (giong thay SIM): admin/subadmin xem
      // het; lanh dao xem cay don vi minh (ke ca ho so admin tao, don_vi NULL);
      // nhan su khac chi xem ho so minh gui.
      async function kcCanView(rec) {
        if (isPrivileged) return true;
        if (rec.created_by === me.id) return true;
        if (isLeaderLike && me.don_vi_id) {
          const ok = await env.DB.prepare(unitSubtreeCTE() + " SELECT 1 FROM kh_caplai_requests WHERE id = ? AND (don_vi_id IS NULL OR don_vi_id IN (SELECT id FROM subtree))").bind(me.don_vi_id, rec.id).first();
          return !!ok;
        }
        return false;
      }
      if (path === "/api/kh-caplai" && method === "POST") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen dung module Quan ly ho so KH", 403);
        await ensureKhCaplaiTable(env);
        const ct = request.headers.get("content-type") || "";
        if (!ct.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const soThueBao = toText(fd.get("so_thue_bao")).replace(/\D/g, "");
        const tenKh = toText(fd.get("ten_kh"));
        const ngaySinh = toText(fd.get("ngay_sinh"));
        const soGiayTo = toText(fd.get("so_giay_to"));
        const ngayCanHuy = toText(fd.get("ngay_can_huy"));
        const lyDo = toText(fd.get("ly_do"));
        const ttSmcs = toText(fd.get("trang_thai_smcs"));
        const loaiSo = toText(fd.get("loai_so"));
        const ghiChu = toText(fd.get("ghi_chu"));
        const userCcbs = toText(fd.get("user_ccbs"));
        const ocrTrangThai = toText(fd.get("ocr_trang_thai"));
        const ocrTenKh = toText(fd.get("ocr_ten_kh"));
        const ocrNgaySinh = toText(fd.get("ocr_ngay_sinh"));
        const ocrSoDoc = toText(fd.get("ocr_so_doc"));
        if (!/^\d{10}$/.test(soThueBao)) return err("So thue bao phai la 10 chu so", 422);
        if (!tenKh) return err("Thieu ho ten khach hang", 422);
        if (!ngaySinh) return err("Thieu ngay thang nam sinh", 422);
        if (!soGiayTo) return err("Thieu so CCCD/CC/ho chieu", 422);
        if (!ngayCanHuy) return err("Thieu ngay bi CAN huy", 422);
        if (!KC_LY_DO.includes(lyDo)) return err("Ly do de nghi cap so khong hop le", 422);
        if (!KC_SMCS.includes(ttSmcs)) return err("Trang thai so thue bao tren SMCS khong hop le", 422);
        if (!KC_LOAI_SO.includes(loaiSo)) return err("Loai so thue bao khong hop le", 422);
        if (!ghiChu) return err("Thieu ghi chu", 422);
        if (!userCcbs) return err("Thieu User CCBS cua NVKD", 422);
        const fSmcs = fd.get("smcs");
        const fTruoc = fd.get("cccd_truoc");
        const fSau = fd.get("cccd_sau");
        const fPhieu = fd.get("phieu");
        const fCamKet = fd.get("cam_ket");
        const fPhoiCu = fd.get("phoi_cu");
        const fChanDung = fd.get("chan_dung");
        if (!fSmcs || !fSmcs.size) return err("Chua co anh tra cuu thong tin tren SMCS", 422);
        if (!fTruoc || !fTruoc.size) return err("Chua co anh CCCD mat truoc", 422);
        if (!fSau || !fSau.size) return err("Chua co anh CCCD mat sau", 422);
        if (!fPhieu || !fPhieu.size) return err("Chua co anh phieu yeu cau", 422);
        if (!fCamKet || !fCamKet.size) return err("Chua co anh ban cam ket", 422);
        if (!fChanDung || !fChanDung.size) return err("Chua co anh chan dung", 422);
        const fileChecks = [
          ["anh tra cuu SMCS", fSmcs, false], ["CCCD mat truoc", fTruoc, false],
          ["CCCD mat sau", fSau, false], ["phieu yeu cau", fPhieu, false],
          ["ban cam ket", fCamKet, false], ["phoi SIM goc", fPhoiCu, false],
          ["anh chan dung", fChanDung, false],
        ];
        for (const [label, f, allowPdf] of fileChecks) {
          const e = khSimFileError(label, f, allowPdf);
          if (e) return err(e, 422);
        }
        const smcsKey = await putKhCaplaiFile(env, "smcs", fSmcs);
        const truocKey = await putKhCaplaiFile(env, "truoc", fTruoc);
        const sauKey = await putKhCaplaiFile(env, "sau", fSau);
        const phieuKey = await putKhCaplaiFile(env, "phieu", fPhieu);
        const camKetKey = await putKhCaplaiFile(env, "camket", fCamKet);
        const phoiCuKey = (fPhoiCu && fPhoiCu.size) ? await putKhCaplaiFile(env, "phoicu", fPhoiCu) : null;
        const chanDungKey = await putKhCaplaiFile(env, "chandung", fChanDung);
        let donViTen = "";
        if (me.don_vi_id) {
          const dv = await env.DB.prepare("SELECT ten_don_vi FROM don_vi WHERE id = ?").bind(me.don_vi_id).first();
          if (dv) donViTen = dv.ten_don_vi || "";
        }
        const r = await env.DB.prepare(
          "INSERT INTO kh_caplai_requests (so_thue_bao, ten_kh, ngay_sinh, so_giay_to, ngay_can_huy, ly_do, trang_thai_smcs, loai_so, smcs_key, cccd_truoc_key, cccd_sau_key, phieu_key, cam_ket_key, phoi_cu_key, chan_dung_key, ghi_chu, user_ccbs, trang_thai, created_by, created_by_ten, ma_hrm, don_vi_id, don_vi_ten, created_at, updated_at, ocr_trang_thai, ocr_ten_kh, ocr_ngay_sinh, ocr_so_doc) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
        ).bind(soThueBao, tenKh, ngaySinh, soGiayTo, ngayCanHuy, lyDo, ttSmcs, loaiSo, smcsKey, truocKey, sauKey, phieuKey, camKetKey, phoiCuKey, chanDungKey, ghiChu, userCcbs, "CHO_XU_LY", me.id, me.ho_ten, (me.ma_hrm || me.ma_nhan_vien || ""), me.don_vi_id || null, donViTen, saigonNow(), saigonNow(), ocrTrangThai, ocrTenKh, ocrNgaySinh, ocrSoDoc).run();
        notifyKhNew(env, ctx, { title: "📁 Hồ sơ KH mới: cấp lại số", body: (me.ho_ten || "NVKD") + " vừa gửi phiếu cấp lại số — " + soThueBao, url: "/?panel=panel-kh-caplai", creatorId: me.id });
        return json({ ok: true, id: r.meta.last_row_id });
      }
      if (path === "/api/kh-caplai" && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhCaplaiTable(env);
        const thang = url.searchParams.get("thang") || saigonNow().slice(0, 7);
        if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(thang)) return err("Thang khong hop le (YYYY-MM)", 422);
        const limit = Math.min(200, Number(url.searchParams.get("limit")) || 100);
        let sql = "SELECT k.id, k.so_thue_bao, k.ten_kh, k.ngay_sinh, k.so_giay_to, k.ngay_can_huy, k.ly_do, k.trang_thai_smcs, k.ghi_chu, k.user_ccbs, k.trang_thai, k.yeu_cau_ghi_chu, k.ket_qua_xu_ly, k.created_by, k.created_by_ten, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, k.don_vi_id, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten, k.created_at, k.updated_at FROM kh_caplai_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id)";
        const where = ["substr(k.created_at, 1, 7) = ?"];
        let binds = [thang];
        if (!isPrivileged && !isLeaderLike) {
          where.push("k.created_by = ?");
          binds.push(me.id);
        } else if (!isPrivileged && isLeaderLike) {
          // Ho so do admin tao (don_vi_id NULL = toan tinh) thi lanh dao nao
          // cung thay; ho so cua nhan su thi chi lanh dao cua cay don vi do thay.
          where.push("(k.don_vi_id IS NULL OR k.don_vi_id IN (SELECT id FROM subtree))");
          binds.unshift(me.don_vi_id);
          sql = unitSubtreeCTE() + " " + sql;
        }
        sql += " WHERE " + where.join(" AND ") + " ORDER BY k.id DESC LIMIT ?";
        binds.push(limit);
        const res = await env.DB.prepare(sql).bind(...binds).all();
        return json({ ok: true, rows: res.results || [], thang });
      }
      if (kcMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhCaplaiTable(env);
        const rec = await env.DB.prepare("SELECT k.id, k.so_thue_bao, k.ten_kh, k.ngay_sinh, k.so_giay_to, k.ngay_can_huy, k.ly_do, k.trang_thai_smcs, k.loai_so, k.smcs_key, k.cccd_truoc_key, k.cccd_sau_key, k.phieu_key, k.cam_ket_key, k.phoi_cu_key, k.chan_dung_key, k.ghi_chu, k.user_ccbs, k.trang_thai, k.yeu_cau_ghi_chu, k.ket_qua_xu_ly, k.created_by, k.created_by_ten, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, k.don_vi_id, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten, k.created_at, k.updated_at, k.ocr_trang_thai, k.ocr_ten_kh, k.ocr_ngay_sinh, k.ocr_so_doc FROM kh_caplai_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id) WHERE k.id = ?").bind(Number(kcMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!(await kcCanView(rec))) return err("Phieu khong thuoc pham vi cua ban", 403);
        return json({ ok: true, row: rec });
      }
      if (kcReqMatch && method === "POST") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        if (!isAdminLike && !me.can_duyet_khoso) return err("Chi admin hoac tai khoan duoc duyet moi duoc yeu cau cap nhat phieu", 403);
        await ensureKhCaplaiTable(env);
        const rec = await env.DB.prepare("SELECT k.id, k.so_thue_bao, k.ten_kh, k.ngay_sinh, k.so_giay_to, k.ngay_can_huy, k.ly_do, k.trang_thai_smcs, k.loai_so, k.smcs_key, k.cccd_truoc_key, k.cccd_sau_key, k.phieu_key, k.cam_ket_key, k.phoi_cu_key, k.chan_dung_key, k.ghi_chu, k.user_ccbs, k.trang_thai, k.yeu_cau_ghi_chu, k.ket_qua_xu_ly, k.created_by, k.created_by_ten, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, k.don_vi_id, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten, k.created_at, k.updated_at, k.ocr_trang_thai, k.ocr_ten_kh, k.ocr_ngay_sinh, k.ocr_so_doc FROM kh_caplai_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id) WHERE k.id = ?").bind(Number(kcReqMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!(await kcCanView(rec))) return err("Phieu khong thuoc pham vi cua ban", 403);
        if (rec.trang_thai !== "CHO_XU_LY") return err("Chi yeu cau cap nhat duoc phieu dang cho xu ly", 422);
        let body = {};
        try { body = await request.json(); } catch (e) { /* bo qua */ }
        const ghiChu = toText(body.ghi_chu);
        if (!ghiChu) return err("Bat buoc nhap noi dung yeu cau cap nhat lai phieu", 422);
        await env.DB.prepare("UPDATE kh_caplai_requests SET trang_thai = 'CAN_CAP_NHAT', yeu_cau_ghi_chu = ?, updated_at = ? WHERE id = ?").bind(ghiChu, saigonNow(), rec.id).run();
        return json({ ok: true });
      }
      if (kcXuLyMatch && method === "POST") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        if (!isAdminLike && !me.can_duyet_khoso) return err("Chi admin hoac tai khoan duoc duyet moi duoc xu ly phieu", 403);
        await ensureKhCaplaiTable(env);
        const rec = await env.DB.prepare("SELECT k.id, k.so_thue_bao, k.ten_kh, k.ngay_sinh, k.so_giay_to, k.ngay_can_huy, k.ly_do, k.trang_thai_smcs, k.loai_so, k.smcs_key, k.cccd_truoc_key, k.cccd_sau_key, k.phieu_key, k.cam_ket_key, k.phoi_cu_key, k.chan_dung_key, k.ghi_chu, k.user_ccbs, k.trang_thai, k.yeu_cau_ghi_chu, k.ket_qua_xu_ly, k.created_by, k.created_by_ten, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, k.don_vi_id, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten, k.created_at, k.updated_at, k.ocr_trang_thai, k.ocr_ten_kh, k.ocr_ngay_sinh, k.ocr_so_doc FROM kh_caplai_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id) WHERE k.id = ?").bind(Number(kcXuLyMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!(await kcCanView(rec))) return err("Phieu khong thuoc pham vi cua ban", 403);
        if (rec.trang_thai !== "CHO_XU_LY") return err("Chi xu ly duoc phieu dang cho xu ly", 422);
        let body = {};
        try { body = await request.json(); } catch (e) { /* bo qua */ }
        const ketQua = toText(body.ket_qua);
        if (!ketQua) return err("Bat buoc nhap noi dung ket qua da xu ly", 422);
        await env.DB.prepare("UPDATE kh_caplai_requests SET trang_thai = 'DA_XU_LY', ket_qua_xu_ly = ?, updated_at = ? WHERE id = ?").bind(ketQua, saigonNow(), rec.id).run();
        return json({ ok: true });
      }
      if (kcMatch && method === "PUT") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen dung module Quan ly ho so KH", 403);
        await ensureKhCaplaiTable(env);
        const rec = await env.DB.prepare("SELECT k.id, k.so_thue_bao, k.ten_kh, k.ngay_sinh, k.so_giay_to, k.ngay_can_huy, k.ly_do, k.trang_thai_smcs, k.loai_so, k.smcs_key, k.cccd_truoc_key, k.cccd_sau_key, k.phieu_key, k.cam_ket_key, k.phoi_cu_key, k.chan_dung_key, k.ghi_chu, k.user_ccbs, k.trang_thai, k.yeu_cau_ghi_chu, k.ket_qua_xu_ly, k.created_by, k.created_by_ten, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, k.don_vi_id, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten, k.created_at, k.updated_at, k.ocr_trang_thai, k.ocr_ten_kh, k.ocr_ngay_sinh, k.ocr_so_doc FROM kh_caplai_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id) WHERE k.id = ?").bind(Number(kcMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!isAdminLike && rec.created_by !== me.id) return err("Chi nguoi gui phieu hoac admin moi duoc sua", 403);
        if (rec.trang_thai !== "CAN_CAP_NHAT") return err("Phieu chua duoc yeu cau cap nhat lai", 422);
        const ct2 = request.headers.get("content-type") || "";
        if (!ct2.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const soThueBao = toText(fd.get("so_thue_bao")).replace(/\D/g, "");
        const tenKh = toText(fd.get("ten_kh"));
        const ngaySinh = toText(fd.get("ngay_sinh"));
        const soGiayTo = toText(fd.get("so_giay_to"));
        const ngayCanHuy = toText(fd.get("ngay_can_huy"));
        const lyDo = toText(fd.get("ly_do"));
        const ttSmcs = toText(fd.get("trang_thai_smcs"));
        const loaiSo = toText(fd.get("loai_so"));
        const ghiChu = toText(fd.get("ghi_chu"));
        const userCcbs = toText(fd.get("user_ccbs"));
        const ocrTrangThai = toText(fd.get("ocr_trang_thai"));
        const ocrTenKh = toText(fd.get("ocr_ten_kh"));
        const ocrNgaySinh = toText(fd.get("ocr_ngay_sinh"));
        const ocrSoDoc = toText(fd.get("ocr_so_doc"));
        if (!/^\d{10}$/.test(soThueBao)) return err("So thue bao phai la 10 chu so", 422);
        if (!tenKh) return err("Thieu ho ten khach hang", 422);
        if (!ngaySinh) return err("Thieu ngay thang nam sinh", 422);
        if (!soGiayTo) return err("Thieu so CCCD/CC/ho chieu", 422);
        if (!ngayCanHuy) return err("Thieu ngay bi CAN huy", 422);
        if (!KC_LY_DO.includes(lyDo)) return err("Ly do de nghi cap so khong hop le", 422);
        if (!KC_SMCS.includes(ttSmcs)) return err("Trang thai so thue bao tren SMCS khong hop le", 422);
        if (!KC_LOAI_SO.includes(loaiSo)) return err("Loai so thue bao khong hop le", 422);
        if (!ghiChu) return err("Thieu ghi chu", 422);
        if (!userCcbs) return err("Thieu User CCBS cua NVKD", 422);
        const fSmcs = fd.get("smcs");
        const fTruoc = fd.get("cccd_truoc");
        const fSau = fd.get("cccd_sau");
        const fPhieu = fd.get("phieu");
        const fCamKet = fd.get("cam_ket");
        const fPhoiCu = fd.get("phoi_cu");
        const fChanDung = fd.get("chan_dung");
        const hasNew = (f) => !!(f && f.size);
        if (!hasNew(fSmcs) && !rec.smcs_key) return err("Chua co anh tra cuu thong tin tren SMCS", 422);
        if (!hasNew(fTruoc) && !rec.cccd_truoc_key) return err("Chua co anh CCCD mat truoc", 422);
        if (!hasNew(fSau) && !rec.cccd_sau_key) return err("Chua co anh CCCD mat sau", 422);
        if (!hasNew(fPhieu) && !rec.phieu_key) return err("Chua co anh phieu yeu cau", 422);
        if (!hasNew(fCamKet) && !rec.cam_ket_key) return err("Chua co anh ban cam ket", 422);
        if (!hasNew(fChanDung) && !rec.chan_dung_key) return err("Chua co anh chan dung", 422);
        const fileChecks = [
          ["anh tra cuu SMCS", fSmcs, false], ["CCCD mat truoc", fTruoc, false],
          ["CCCD mat sau", fSau, false], ["phieu yeu cau", fPhieu, false],
          ["ban cam ket", fCamKet, false], ["phoi SIM goc", fPhoiCu, false],
          ["anh chan dung", fChanDung, false],
        ];
        for (const [label, f, allowPdf] of fileChecks) {
          const e = khSimFileError(label, f, allowPdf);
          if (e) return err(e, 422);
        }
        const delOld = async (k) => { if (k && env.ANH) { try { await env.ANH.delete(k); } catch (e) { /* bo qua */ } } };
        const replaceKey = async (slot, f, oldKey) => {
          if (!hasNew(f)) return oldKey;
          const k = await putKhCaplaiFile(env, slot, f);
          await delOld(oldKey);
          return k;
        };
        const smcsKey = await replaceKey("smcs", fSmcs, rec.smcs_key);
        const truocKey = await replaceKey("truoc", fTruoc, rec.cccd_truoc_key);
        const sauKey = await replaceKey("sau", fSau, rec.cccd_sau_key);
        const phieuKey = await replaceKey("phieu", fPhieu, rec.phieu_key);
        const camKetKey = await replaceKey("camket", fCamKet, rec.cam_ket_key);
        const phoiCuKey = await replaceKey("phoicu", fPhoiCu, rec.phoi_cu_key);
        const chanDungKey = await replaceKey("chandung", fChanDung, rec.chan_dung_key);
        await env.DB.prepare(
          "UPDATE kh_caplai_requests SET so_thue_bao = ?, ten_kh = ?, ngay_sinh = ?, so_giay_to = ?, ngay_can_huy = ?, ly_do = ?, trang_thai_smcs = ?, loai_so = ?, smcs_key = ?, cccd_truoc_key = ?, cccd_sau_key = ?, phieu_key = ?, cam_ket_key = ?, phoi_cu_key = ?, chan_dung_key = ?, ghi_chu = ?, user_ccbs = ?, updated_at = ?, ocr_trang_thai = ?, ocr_ten_kh = ?, ocr_ngay_sinh = ?, ocr_so_doc = ?, trang_thai = 'CHO_XU_LY', yeu_cau_ghi_chu = NULL WHERE id = ?"
        ).bind(soThueBao, tenKh, ngaySinh, soGiayTo, ngayCanHuy, lyDo, ttSmcs, loaiSo, smcsKey, truocKey, sauKey, phieuKey, camKetKey, phoiCuKey, chanDungKey, ghiChu, userCcbs, saigonNow(), ocrTrangThai, ocrTenKh, ocrNgaySinh, ocrSoDoc, rec.id).run();
        return json({ ok: true, id: rec.id });
      }
      if (kcFileMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhCaplaiTable(env);
        const rec = await env.DB.prepare("SELECT k.id, k.so_thue_bao, k.ten_kh, k.ngay_sinh, k.so_giay_to, k.ngay_can_huy, k.ly_do, k.trang_thai_smcs, k.loai_so, k.smcs_key, k.cccd_truoc_key, k.cccd_sau_key, k.phieu_key, k.cam_ket_key, k.phoi_cu_key, k.chan_dung_key, k.ghi_chu, k.user_ccbs, k.trang_thai, k.yeu_cau_ghi_chu, k.ket_qua_xu_ly, k.created_by, k.created_by_ten, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, k.don_vi_id, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten, k.created_at, k.updated_at, k.ocr_trang_thai, k.ocr_ten_kh, k.ocr_ngay_sinh, k.ocr_so_doc FROM kh_caplai_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id) WHERE k.id = ?").bind(Number(kcFileMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!(await kcCanView(rec))) return err("Phieu khong thuoc pham vi cua ban", 403);
        const slot = url.searchParams.get("slot") || "";
        let key = null;
        if (slot === "smcs") key = rec.smcs_key;
        else if (slot === "truoc") key = rec.cccd_truoc_key;
        else if (slot === "sau") key = rec.cccd_sau_key;
        else if (slot === "phieu") key = rec.phieu_key;
        else if (slot === "camket") key = rec.cam_ket_key;
        else if (slot === "phoicu") key = rec.phoi_cu_key;
        else if (slot === "chandung") key = rec.chan_dung_key;
        if (!key) return err("Khong tim thay file", 404);
        if (!env.ANH) return err("Chua cau hinh R2 Object Storage", 501);
        const obj = await env.ANH.get(key);
        if (!obj) return err("Khong tim thay file", 404);
        const headers = new Headers();
        obj.writeHttpMetadata(headers);
        headers.set("Cache-Control", "no-store");
        headers.set("Access-Control-Allow-Origin", "*");
        return new Response(obj.body, { headers });
      }

      if (kcMauMatch && method === "POST") {
        if (!isAdminLike) return err("Chi admin moi duoc upload mau phieu", 403);
        if (!["phieu", "camket"].includes(kcMauMatch[1])) return err("Loai mau khong hop le", 422);
        await ensureKhCaplaiMauTable(env);
        const ct = request.headers.get("content-type") || "";
        if (!ct.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const f = fd.get("mau");
        if (!f || !f.size) return err("Chua chon file mau", 422);
        const mExt = String(f.name || "").split(".").pop().toLowerCase();
        const mOk = f.type === "application/pdf" || f.type === "application/vnd.openxmlformats-officedocument.wordprocessingml.document" || f.type === "application/msword" || mExt === "pdf" || mExt === "docx" || mExt === "doc";
        if (!mOk) return err("Mau phieu chi nhan file PDF hoac Docx", 422);
        if (f.size > 10 * 1024 * 1024) return err("File mau vuot qua 10MB", 422);
        const key = await putKhCaplaiMau(env, kcMauMatch[1], f);
        const old = await env.DB.prepare("SELECT r2_key FROM kh_caplai_templates WHERE loai = ?").bind(kcMauMatch[1]).first();
        if (old && old.r2_key && old.r2_key !== key && env.ANH) { try { await env.ANH.delete(old.r2_key); } catch (e) { /* bo qua */ } }
        await env.DB.prepare("INSERT INTO kh_caplai_templates (loai, r2_key, ten_file, mime, updated_by, updated_at) VALUES (?,?,?,?,?,?) ON CONFLICT(loai) DO UPDATE SET r2_key = excluded.r2_key, ten_file = excluded.ten_file, mime = excluded.mime, updated_by = excluded.updated_by, updated_at = excluded.updated_at").bind(kcMauMatch[1], key, f.name || "", f.type || "", me.id, saigonNow()).run();
        return json({ ok: true, ten_file: f.name || "" });
      }
      if (path === "/api/kh-caplai/mau" && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhCaplaiMauTable(env);
        const res = await env.DB.prepare("SELECT loai, ten_file, updated_at FROM kh_caplai_templates").all();
        const out = { phieu: null, camket: null };
        for (const r of (res.results || [])) out[r.loai] = { ten_file: r.ten_file || "", updated_at: r.updated_at || "" };
        return json({ ok: true, mau: out });
      }
      if (kcMauMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        if (!["phieu", "camket"].includes(kcMauMatch[1])) return err("Loai mau khong hop le", 422);
        await ensureKhCaplaiMauTable(env);
        const tpl = await env.DB.prepare("SELECT r2_key, ten_file, mime FROM kh_caplai_templates WHERE loai = ?").bind(kcMauMatch[1]).first();
        if (!tpl || !tpl.r2_key) return err("Chua co mau phieu nay — vui long lien he admin de upload mau", 404);
        if (!env.ANH) return err("Chua cau hinh R2 Object Storage", 501);
        const obj = await env.ANH.get(tpl.r2_key);
        if (!obj) return err("Khong tim thay file mau", 404);
        const headers = new Headers();
        obj.writeHttpMetadata(headers);
        headers.set("Cache-Control", "no-store");
        headers.set("Access-Control-Allow-Origin", "*");
        headers.set("Content-Disposition", 'attachment; filename="' + String(tpl.ten_file || "mau").replace(/"/g, "") + '"');
        return new Response(obj.body, { headers });
      }
      // ---- Ho so KH yeu cau cap nhat TTTB ----
      const ktMatch = path.match(/^\/api\/kh-tttb\/(\d+)$/);
      const ktDuyetMatch = path.match(/^\/api\/kh-tttb\/(\d+)\/duyet$/);
      const ktHuyMatch = path.match(/^\/api\/kh-tttb\/(\d+)\/huy-duyet$/);
      const ktFileMatch = path.match(/^\/api\/kh-tttb\/(\d+)\/file$/);
      const ktMauMatch = path.match(/^\/api\/kh-tttb\/mau\/([a-z]+)$/);
      const KT_SELECT = "SELECT k.id, k.so_thue_bao, k.ten_thue_bao, k.loai_giay_to, k.so_giay_to, k.ngay_sinh, k.phieu_key, k.cam_ket_key, k.cccd_truoc_key, k.cccd_sau_key, k.chan_dung_key, k.phoi_cu_key, k.khac_keys, k.ghi_chu, k.ocr_trang_thai, k.ocr_ten_kh, k.ocr_ngay_sinh, k.ocr_so_doc, k.trang_thai, k.ly_do_huy, k.created_by, k.created_by_ten, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, k.don_vi_id, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten, k.created_at, k.updated_at FROM kh_tttb_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id)";
      // Pham vi xem ho so TTTB (giong thay SIM / cap lai so): admin/subadmin
      // xem het; lanh dao xem cay don vi minh (ke ca ho so admin tao,
      // don_vi NULL); nhan su khac chi xem ho so minh gui.
      async function ktCanView(rec) {
        if (isPrivileged) return true;
        if (rec.created_by === me.id) return true;
        if (isLeaderLike && me.don_vi_id) {
          const ok = await env.DB.prepare(unitSubtreeCTE() + " SELECT 1 FROM kh_tttb_requests WHERE id = ? AND (don_vi_id IS NULL OR don_vi_id IN (SELECT id FROM subtree))").bind(me.don_vi_id, rec.id).first();
          return !!ok;
        }
        return false;
      }
      if (path === "/api/kh-tttb" && method === "POST") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen dung module Quan ly ho so KH", 403);
        await ensureKhTttbTable(env);
        const ct = request.headers.get("content-type") || "";
        if (!ct.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const soThueBao = toText(fd.get("so_thue_bao")).replace(/\D/g, "");
        const tenThueBao = toText(fd.get("ten_thue_bao"));
        const loaiGiayTo = toText(fd.get("loai_giay_to"));
        const soGiayTo = toText(fd.get("so_giay_to"));
        const ngaySinh = toText(fd.get("ngay_sinh"));
        const ghiChu = toText(fd.get("ghi_chu"));
        const ocrTrangThai = toText(fd.get("ocr_trang_thai"));
        const ocrTenKh = toText(fd.get("ocr_ten_kh"));
        const ocrNgaySinh = toText(fd.get("ocr_ngay_sinh"));
        const ocrSoDoc = toText(fd.get("ocr_so_doc"));
        if (!/^\d{10}$/.test(soThueBao)) return err("So thue bao phai la 10 chu so", 422);
        if (!tenThueBao) return err("Thieu ho ten thue bao", 422);
        if (!KT_DOC_TYPES.includes(loaiGiayTo)) return err("Loai giay to khong hop le", 422);
        if (!soGiayTo) return err("Thieu so CCCD/CC/ho chieu", 422);
        if (!ngaySinh) return err("Thieu ngay thang nam sinh", 422);
        if (!ghiChu) return err("Thieu ghi chu", 422);
        const fPhieu = fd.get("phieu");
        const fCamKet = fd.get("cam_ket");
        const fTruoc = fd.get("cccd_truoc");
        const fSau = fd.get("cccd_sau");
        const fChanDung = fd.get("chan_dung");
        const fPhoiCu = fd.get("phoi_cu");
        const fKhac = fd.getAll("khac").filter((f) => f && f.size > 0);
        if (!fPhieu || !fPhieu.size) return err("Chua co anh phieu yeu cau cap nhat TTTB", 422);
        if (!fCamKet || !fCamKet.size) return err("Chua co anh ban cam ket", 422);
        if (!fTruoc || !fTruoc.size) return err("Chua co anh giay to mat truoc", 422);
        if (loaiGiayTo === "CCCD" && (!fSau || !fSau.size)) return err("Chua co anh CCCD mat sau", 422);
        if (!fChanDung || !fChanDung.size) return err("Chua co anh chan dung", 422);
        if (!fPhoiCu || !fPhoiCu.size) return err("Chua co anh phoi SIM goc", 422);
        if (fKhac.length > 10) return err("Giay to khac toi da 10 file", 422);
        const fileChecks = [
          ["phieu yeu cau", fPhieu, false], ["ban cam ket", fCamKet, false],
          ["giay to mat truoc", fTruoc, false], ["giay to mat sau", fSau, false],
          ["anh chan dung", fChanDung, false], ["phoi SIM goc", fPhoiCu, false],
        ];
        for (const [label, f, allowPdf] of fileChecks) {
          const e = khSimFileError(label, f, allowPdf);
          if (e) return err(e, 422);
        }
        for (let i = 0; i < fKhac.length; i++) {
          const e = khSimFileError("giay to khac " + (i + 1), fKhac[i], true);
          if (e) return err(e, 422);
        }
        const phieuKey = await putKhTttbFile(env, "phieu", fPhieu, false);
        const camKetKey = await putKhTttbFile(env, "camket", fCamKet, false);
        const truocKey = await putKhTttbFile(env, "truoc", fTruoc, false);
        const sauKey = (fSau && fSau.size) ? await putKhTttbFile(env, "sau", fSau, false) : null;
        const chanDungKey = await putKhTttbFile(env, "chandung", fChanDung, false);
        const phoiCuKey = await putKhTttbFile(env, "phoicu", fPhoiCu, false);
        const khacKeys = [];
        for (let i = 0; i < fKhac.length; i++) khacKeys.push(await putKhTttbFile(env, "khac" + i, fKhac[i], true));
        let donViTen = "";
        if (me.don_vi_id) {
          const dv = await env.DB.prepare("SELECT ten_don_vi FROM don_vi WHERE id = ?").bind(me.don_vi_id).first();
          if (dv) donViTen = dv.ten_don_vi || "";
        }
        const r = await env.DB.prepare(
          "INSERT INTO kh_tttb_requests (so_thue_bao, ten_thue_bao, loai_giay_to, so_giay_to, ngay_sinh, phieu_key, cam_ket_key, cccd_truoc_key, cccd_sau_key, chan_dung_key, phoi_cu_key, khac_keys, ghi_chu, ocr_trang_thai, ocr_ten_kh, ocr_ngay_sinh, ocr_so_doc, trang_thai, created_by, created_by_ten, ma_hrm, don_vi_id, don_vi_ten, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
        ).bind(soThueBao, tenThueBao, loaiGiayTo, soGiayTo, ngaySinh, phieuKey, camKetKey, truocKey, sauKey, chanDungKey, phoiCuKey, JSON.stringify(khacKeys), ghiChu, ocrTrangThai, ocrTenKh, ocrNgaySinh, ocrSoDoc, "CHO_DUYET", me.id, me.ho_ten, (me.ma_hrm || me.ma_nhan_vien || ""), me.don_vi_id || null, donViTen, saigonNow(), saigonNow()).run();
        notifyKhNew(env, ctx, { title: "📁 Hồ sơ KH mới: cập nhật TTTB", body: (me.ho_ten || "NVKD") + " vừa gửi phiếu cập nhật TTTB — " + soThueBao, url: "/?panel=panel-kh-tttb", creatorId: me.id });
        return json({ ok: true, id: r.meta.last_row_id });
      }
      if (path === "/api/kh-tttb" && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhTttbTable(env);
        const thang = url.searchParams.get("thang") || saigonNow().slice(0, 7);
        if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(thang)) return err("Thang khong hop le (YYYY-MM)", 422);
        const limit = Math.min(200, Number(url.searchParams.get("limit")) || 100);
        let sql = "SELECT k.id, k.so_thue_bao, k.ten_thue_bao, k.loai_giay_to, k.so_giay_to, k.ngay_sinh, k.ghi_chu, k.trang_thai, k.ly_do_huy, k.created_by, k.created_by_ten, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, k.don_vi_id, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten, k.created_at, k.updated_at FROM kh_tttb_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id)";
        const where = ["substr(k.created_at, 1, 7) = ?"];
        let binds = [thang];
        if (!isPrivileged && !isLeaderLike) {
          where.push("k.created_by = ?");
          binds.push(me.id);
        } else if (!isPrivileged && isLeaderLike) {
          where.push("(k.don_vi_id IS NULL OR k.don_vi_id IN (SELECT id FROM subtree))");
          binds.unshift(me.don_vi_id);
          sql = unitSubtreeCTE() + " " + sql;
        }
        sql += " WHERE " + where.join(" AND ") + " ORDER BY k.id DESC LIMIT ?";
        binds.push(limit);
        const res = await env.DB.prepare(sql).bind(...binds).all();
        return json({ ok: true, rows: res.results || [], thang });
      }
      if (ktMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhTttbTable(env);
        const rec = await env.DB.prepare(KT_SELECT + " WHERE k.id = ?").bind(Number(ktMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!(await ktCanView(rec))) return err("Phieu khong thuoc pham vi cua ban", 403);
        return json({ ok: true, row: rec });
      }
      if (ktDuyetMatch && method === "POST") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        if (!isAdminLike && !me.can_duyet_khoso) return err("Chi admin hoac tai khoan duoc duyet moi duoc duyet phieu", 403);
        await ensureKhTttbTable(env);
        const rec = await env.DB.prepare(KT_SELECT + " WHERE k.id = ?").bind(Number(ktDuyetMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!(await ktCanView(rec))) return err("Phieu khong thuoc pham vi cua ban", 403);
        if (rec.trang_thai !== "CHO_DUYET") return err("Chi duyet duoc phieu dang cho duyet", 422);
        await env.DB.prepare("UPDATE kh_tttb_requests SET trang_thai = 'DA_DUYET', updated_at = ? WHERE id = ?").bind(saigonNow(), rec.id).run();
        return json({ ok: true });
      }
      if (ktHuyMatch && method === "POST") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        if (!isAdminLike && !me.can_duyet_khoso) return err("Chi admin hoac tai khoan duoc duyet moi duoc huy duyet phieu", 403);
        await ensureKhTttbTable(env);
        const rec = await env.DB.prepare(KT_SELECT + " WHERE k.id = ?").bind(Number(ktHuyMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!(await ktCanView(rec))) return err("Phieu khong thuoc pham vi cua ban", 403);
        if (rec.trang_thai !== "CHO_DUYET") return err("Chi huy duyet duoc phieu dang cho duyet", 422);
        let body = {};
        try { body = await request.json(); } catch (e) { /* bo qua */ }
        const lyDo = toText(body.ly_do);
        if (!lyDo) return err("Bat buoc nhap noi dung yeu cau nhan vien hoan thien / khac phuc", 422);
        await env.DB.prepare("UPDATE kh_tttb_requests SET trang_thai = 'HUY_DUYET', ly_do_huy = ?, updated_at = ? WHERE id = ?").bind(lyDo, saigonNow(), rec.id).run();
        return json({ ok: true });
      }
      if (ktMatch && method === "PUT") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen dung module Quan ly ho so KH", 403);
        await ensureKhTttbTable(env);
        const rec = await env.DB.prepare(KT_SELECT + " WHERE k.id = ?").bind(Number(ktMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!isAdminLike && rec.created_by !== me.id) return err("Chi nguoi gui phieu hoac admin moi duoc sua", 403);
        if (rec.trang_thai !== "HUY_DUYET") return err("Chi sua duoc phieu da bi huy duyet (chua hop le)", 422);
        const ct2 = request.headers.get("content-type") || "";
        if (!ct2.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const soThueBao = toText(fd.get("so_thue_bao")).replace(/\D/g, "");
        const tenThueBao = toText(fd.get("ten_thue_bao"));
        const loaiGiayTo = toText(fd.get("loai_giay_to"));
        const soGiayTo = toText(fd.get("so_giay_to"));
        const ngaySinh = toText(fd.get("ngay_sinh"));
        const ghiChu = toText(fd.get("ghi_chu"));
        const ocrTrangThai = toText(fd.get("ocr_trang_thai"));
        const ocrTenKh = toText(fd.get("ocr_ten_kh"));
        const ocrNgaySinh = toText(fd.get("ocr_ngay_sinh"));
        const ocrSoDoc = toText(fd.get("ocr_so_doc"));
        if (!/^\d{10}$/.test(soThueBao)) return err("So thue bao phai la 10 chu so", 422);
        if (!tenThueBao) return err("Thieu ho ten thue bao", 422);
        if (!KT_DOC_TYPES.includes(loaiGiayTo)) return err("Loai giay to khong hop le", 422);
        if (!soGiayTo) return err("Thieu so CCCD/CC/ho chieu", 422);
        if (!ngaySinh) return err("Thieu ngay thang nam sinh", 422);
        if (!ghiChu) return err("Thieu ghi chu", 422);
        const fPhieu = fd.get("phieu");
        const fCamKet = fd.get("cam_ket");
        const fTruoc = fd.get("cccd_truoc");
        const fSau = fd.get("cccd_sau");
        const fChanDung = fd.get("chan_dung");
        const fPhoiCu = fd.get("phoi_cu");
        const fKhac = fd.getAll("khac").filter((f) => f && f.size > 0);
        const hasNew = (f) => !!(f && f.size);
        if (!hasNew(fPhieu) && !rec.phieu_key) return err("Chua co anh phieu yeu cau cap nhat TTTB", 422);
        if (!hasNew(fCamKet) && !rec.cam_ket_key) return err("Chua co anh ban cam ket", 422);
        if (!hasNew(fTruoc) && !rec.cccd_truoc_key) return err("Chua co anh giay to mat truoc", 422);
        if (loaiGiayTo === "CCCD" && !hasNew(fSau) && !rec.cccd_sau_key) return err("Chua co anh CCCD mat sau", 422);
        if (!hasNew(fChanDung) && !rec.chan_dung_key) return err("Chua co anh chan dung", 422);
        if (!hasNew(fPhoiCu) && !rec.phoi_cu_key) return err("Chua co anh phoi SIM goc", 422);
        if (fKhac.length > 10) return err("Giay to khac toi da 10 file", 422);
        const fileChecks = [
          ["phieu yeu cau", fPhieu, false], ["ban cam ket", fCamKet, false],
          ["giay to mat truoc", fTruoc, false], ["giay to mat sau", fSau, false],
          ["anh chan dung", fChanDung, false], ["phoi SIM goc", fPhoiCu, false],
        ];
        for (const [label, f, allowPdf] of fileChecks) {
          const e = khSimFileError(label, f, allowPdf);
          if (e) return err(e, 422);
        }
        for (let i = 0; i < fKhac.length; i++) {
          const e = khSimFileError("giay to khac " + (i + 1), fKhac[i], true);
          if (e) return err(e, 422);
        }
        const delOld = async (k) => { if (k && env.ANH) { try { await env.ANH.delete(k); } catch (e) { /* bo qua */ } } };
        const replaceKey = async (slot, f, oldKey, allowPdf) => {
          if (!hasNew(f)) return oldKey;
          const k = await putKhTttbFile(env, slot, f, allowPdf);
          await delOld(oldKey);
          return k;
        };
        const phieuKey = await replaceKey("phieu", fPhieu, rec.phieu_key, false);
        const camKetKey = await replaceKey("camket", fCamKet, rec.cam_ket_key, false);
        const truocKey = await replaceKey("truoc", fTruoc, rec.cccd_truoc_key, false);
        const sauKey = await replaceKey("sau", fSau, rec.cccd_sau_key, false);
        const chanDungKey = await replaceKey("chandung", fChanDung, rec.chan_dung_key, false);
        const phoiCuKey = await replaceKey("phoicu", fPhoiCu, rec.phoi_cu_key, false);
        let oldKhac = [];
        try { oldKhac = JSON.parse(rec.khac_keys || "[]"); } catch (e) { oldKhac = []; }
        let khacKeys = oldKhac;
        if (fKhac.length) {
          for (const k of oldKhac) await delOld(k);
          khacKeys = [];
          for (let i = 0; i < fKhac.length; i++) khacKeys.push(await putKhTttbFile(env, "khac" + i, fKhac[i], true));
        }
        await env.DB.prepare(
          "UPDATE kh_tttb_requests SET so_thue_bao = ?, ten_thue_bao = ?, loai_giay_to = ?, so_giay_to = ?, ngay_sinh = ?, phieu_key = ?, cam_ket_key = ?, cccd_truoc_key = ?, cccd_sau_key = ?, chan_dung_key = ?, phoi_cu_key = ?, khac_keys = ?, ghi_chu = ?, ocr_trang_thai = ?, ocr_ten_kh = ?, ocr_ngay_sinh = ?, ocr_so_doc = ?, trang_thai = 'CHO_DUYET', ly_do_huy = NULL, updated_at = ? WHERE id = ?"
        ).bind(soThueBao, tenThueBao, loaiGiayTo, soGiayTo, ngaySinh, phieuKey, camKetKey, truocKey, sauKey, chanDungKey, phoiCuKey, JSON.stringify(khacKeys), ghiChu, ocrTrangThai, ocrTenKh, ocrNgaySinh, ocrSoDoc, saigonNow(), rec.id).run();
        return json({ ok: true, id: rec.id });
      }
      if (ktFileMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhTttbTable(env);
        const rec = await env.DB.prepare(KT_SELECT + " WHERE k.id = ?").bind(Number(ktFileMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!(await ktCanView(rec))) return err("Phieu khong thuoc pham vi cua ban", 403);
        const slot = url.searchParams.get("slot") || "";
        const idx = Number(url.searchParams.get("idx") || 0);
        let key = null;
        if (slot === "phieu") key = rec.phieu_key;
        else if (slot === "camket") key = rec.cam_ket_key;
        else if (slot === "truoc") key = rec.cccd_truoc_key;
        else if (slot === "sau") key = rec.cccd_sau_key;
        else if (slot === "chandung") key = rec.chan_dung_key;
        else if (slot === "phoicu") key = rec.phoi_cu_key;
        else if (slot === "khac") {
          let arr = [];
          try { arr = JSON.parse(rec.khac_keys || "[]"); } catch (e) { arr = []; }
          key = arr[idx] || null;
        }
        if (!key) return err("Khong tim thay file", 404);
        if (!env.ANH) return err("Chua cau hinh R2 Object Storage", 501);
        const obj = await env.ANH.get(key);
        if (!obj) return err("Khong tim thay file", 404);
        const headers = new Headers();
        obj.writeHttpMetadata(headers);
        headers.set("Cache-Control", "no-store");
        headers.set("Access-Control-Allow-Origin", "*");
        return new Response(obj.body, { headers });
      }
      if (ktMauMatch && method === "POST") {
        if (!isAdminLike) return err("Chi admin moi duoc upload mau phieu", 403);
        if (!KT_MAU_LOAI.includes(ktMauMatch[1])) return err("Loai mau khong hop le", 422);
        await ensureKhTttbMauTable(env);
        const ct = request.headers.get("content-type") || "";
        if (!ct.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const f = fd.get("mau");
        if (!f || !f.size) return err("Chua chon file mau", 422);
        const mExt = String(f.name || "").split(".").pop().toLowerCase();
        const mOk = f.type === "application/pdf" || f.type === "application/vnd.openxmlformats-officedocument.wordprocessingml.document" || f.type === "application/msword" || mExt === "pdf" || mExt === "docx" || mExt === "doc";
        if (!mOk) return err("Mau phieu chi nhan file PDF hoac Docx", 422);
        if (f.size > 10 * 1024 * 1024) return err("File mau vuot qua 10MB", 422);
        const key = await putKhTttbMau(env, ktMauMatch[1], f);
        const old = await env.DB.prepare("SELECT r2_key FROM kh_tttb_templates WHERE loai = ?").bind(ktMauMatch[1]).first();
        if (old && old.r2_key && old.r2_key !== key && env.ANH) { try { await env.ANH.delete(old.r2_key); } catch (e) { /* bo qua */ } }
        await env.DB.prepare("INSERT INTO kh_tttb_templates (loai, r2_key, ten_file, mime, updated_by, updated_at) VALUES (?,?,?,?,?,?) ON CONFLICT(loai) DO UPDATE SET r2_key = excluded.r2_key, ten_file = excluded.ten_file, mime = excluded.mime, updated_by = excluded.updated_by, updated_at = excluded.updated_at").bind(ktMauMatch[1], key, f.name || "", f.type || "", me.id, saigonNow()).run();
        return json({ ok: true, ten_file: f.name || "" });
      }
      if (path === "/api/kh-tttb/mau" && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhTttbMauTable(env);
        const res = await env.DB.prepare("SELECT loai, ten_file, updated_at FROM kh_tttb_templates").all();
        const out = { phieu: null, camket: null };
        for (const r of (res.results || [])) out[r.loai] = { ten_file: r.ten_file || "", updated_at: r.updated_at || "" };
        return json({ ok: true, mau: out });
      }
      if (ktMauMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        if (!KT_MAU_LOAI.includes(ktMauMatch[1])) return err("Loai mau khong hop le", 422);
        await ensureKhTttbMauTable(env);
        const tpl = await env.DB.prepare("SELECT r2_key, ten_file, mime FROM kh_tttb_templates WHERE loai = ?").bind(ktMauMatch[1]).first();
        if (!tpl || !tpl.r2_key) return err("Chua co mau phieu nay — vui long lien he admin de upload mau", 404);
        if (!env.ANH) return err("Chua cau hinh R2 Object Storage", 501);
        const obj = await env.ANH.get(tpl.r2_key);
        if (!obj) return err("Khong tim thay file mau", 404);
        const headers = new Headers();
        obj.writeHttpMetadata(headers);
        headers.set("Cache-Control", "no-store");
        headers.set("Access-Control-Allow-Origin", "*");
        headers.set("Content-Disposition", 'attachment; filename="' + String(tpl.ten_file || "mau").replace(/"/g, "") + '"');
        return new Response(obj.body, { headers });
      }
      if (path === "/api/kh-tttb/reports" && method === "GET") {
        if (!hasModule(me, "reports")) return err("Tai khoan khong co quyen xem bao cao", 403);
        await ensureKhTttbTable(env);
        const thang = url.searchParams.get("thang") || saigonNow().slice(0, 7);
        if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(thang)) return err("Thang khong hop le (YYYY-MM)", 422);
        const tt = url.searchParams.get("trang_thai") || "";
        if (tt && !["CHO_DUYET", "DA_DUYET", "HUY_DUYET"].includes(tt)) return err("Trang thai khong hop le", 422);
        const dvId = Number(url.searchParams.get("don_vi_id") || 0);
        const nvId = Number(url.searchParams.get("created_by") || 0);
        const q = (url.searchParams.get("q") || "").trim();
        let sql = "SELECT k.id, k.so_thue_bao, k.ten_thue_bao, k.loai_giay_to, k.so_giay_to, k.ngay_sinh, k.trang_thai, k.ly_do_huy, k.created_by, k.created_by_ten, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, k.don_vi_id, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten, k.created_at, k.updated_at FROM kh_tttb_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id)";
        const where = ["substr(k.created_at, 1, 7) = ?"];
        let binds = [thang];
        if (!isPrivileged && !isLeaderLike) {
          where.push("k.created_by = ?");
          binds.push(me.id);
        } else if (!isPrivileged && isLeaderLike) {
          where.push("(k.don_vi_id IS NULL OR k.don_vi_id IN (SELECT id FROM subtree))");
          binds.unshift(me.don_vi_id);
          sql = unitSubtreeCTE() + " " + sql;
        }
        if (dvId) { where.push("COALESCE(k.don_vi_id, u.don_vi_id) = ?"); binds.push(dvId); }
        if (nvId) { where.push("k.created_by = ?"); binds.push(nvId); }
        if (tt) { where.push("k.trang_thai = ?"); binds.push(tt); }
        sql += " WHERE " + where.join(" AND ") + " ORDER BY k.id DESC LIMIT 1000";
        const res = await env.DB.prepare(sql).bind(...binds).all();
        let rows = res.results || [];
        if (q) {
          const nq = q.toLowerCase();
          rows = rows.filter((r) => String(r.so_thue_bao || "").includes(q) || String(r.ten_thue_bao || "").toLowerCase().includes(nq) || String(r.ma_hrm || "").toLowerCase().includes(nq));
        }
        const agg = (list) => {
          const tong = list.length;
          const da = list.filter((r) => r.trang_thai === "DA_DUYET").length;
          const cho = list.filter((r) => r.trang_thai === "CHO_DUYET").length;
          const huy = list.filter((r) => r.trang_thai === "HUY_DUYET").length;
          return { tong, da_duyet: da, cho_duyet: cho, huy_duyet: huy, ty_le: tong ? Math.round(da / tong * 1000) / 10 : 0 };
        };
        const byUnitMap = new Map();
        for (const r of rows) {
          const k = r.don_vi_id || 0;
          if (!byUnitMap.has(k)) byUnitMap.set(k, { don_vi_id: k, don_vi_ten: r.don_vi_ten || "Chưa xác định đơn vị", list: [] });
          byUnitMap.get(k).list.push(r);
        }
        const by_unit = [...byUnitMap.values()].map((g) => ({ don_vi_id: g.don_vi_id, don_vi_ten: g.don_vi_ten, ...agg(g.list) })).sort((a, b) => b.tong - a.tong);
        const byStaffMap = new Map();
        for (const r of rows) {
          const k = r.created_by || 0;
          if (!byStaffMap.has(k)) byStaffMap.set(k, { created_by: k, ten: r.created_by_ten || "", ma_hrm: r.ma_hrm || "", don_vi_ten: r.don_vi_ten || "", list: [] });
          byStaffMap.get(k).list.push(r);
        }
        const by_staff = [...byStaffMap.values()].map((g) => ({ created_by: g.created_by, ten: g.ten, ma_hrm: g.ma_hrm, don_vi_ten: g.don_vi_ten, ...agg(g.list) })).sort((a, b) => b.tong - a.tong);
        return json({ ok: true, thang, ...agg(rows), by_unit, by_staff, rows });
      }
      // ---- Ho so KH yeu cau dang ky goi cuoc / nang / ha / huy goi ----
      // ---- Push notification (Web Push) ----
      if (path === "/api/push/vapid-public-key" && method === "GET") {
        const keys = await getVapidKeys(env);
        return json({ ok: true, publicKey: keys.publicKey });
      }
      if (path === "/api/push/subscribe" && method === "POST") {
        let body = {};
        try { body = await request.json(); } catch (e) { /* bo qua */ }
        const endpoint = toText(body.endpoint);
        const p256dh = toText(body.keys && body.keys.p256dh);
        const auth = toText(body.keys && body.keys.auth);
        if (!endpoint || !p256dh || !auth) return err("Thieu thong tin subscription", 422);
        await ensurePushTables(env);
        await env.DB.prepare("INSERT INTO push_subscriptions (user_id, endpoint, p256dh, auth, created_at) VALUES (?,?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id, p256dh = excluded.p256dh, auth = excluded.auth, created_at = excluded.created_at").bind(me.id, endpoint, p256dh, auth, saigonNow()).run();
        return json({ ok: true });
      }
      if (path === "/api/push/unsubscribe" && method === "POST") {
        let body = {};
        try { body = await request.json(); } catch (e) { /* bo qua */ }
        const endpoint = toText(body.endpoint);
        if (!endpoint) return err("Thieu endpoint", 422);
        await ensurePushTables(env);
        await env.DB.prepare("DELETE FROM push_subscriptions WHERE endpoint = ? AND user_id = ?").bind(endpoint, me.id).run();
        return json({ ok: true });
      }
      const kgMatch = path.match(/^\/api\/kh-goi\/(\d+)$/);
      const kgFileMatch = path.match(/^\/api\/kh-goi\/(\d+)\/file$/);
      const kgMauMatch = path.match(/^\/api\/kh-goi\/mau\/([a-z]+)$/);
      const KG_SELECT = "SELECT k.id, k.so_thue_bao, k.giao_dich, k.goi_cu, k.goi_moi, k.phieu_key, k.ghi_chu, k.created_by, k.created_by_ten, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, k.don_vi_id, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten, k.created_at, k.updated_at FROM kh_goi_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id)";
      // Pham vi xem ho so goi cuoc (giong thay SIM / cap lai so / TTTB):
      // admin/subadmin xem het; lanh dao xem cay don vi minh (ke ca ho so
      // admin tao, don_vi NULL); nhan su khac chi xem ho so minh gui.
      async function kgCanView(rec) {
        if (isPrivileged) return true;
        if (rec.created_by === me.id) return true;
        if (isLeaderLike && me.don_vi_id) {
          const ok = await env.DB.prepare(unitSubtreeCTE() + " SELECT 1 FROM kh_goi_requests WHERE id = ? AND (don_vi_id IS NULL OR don_vi_id IN (SELECT id FROM subtree))").bind(me.don_vi_id, rec.id).first();
          return !!ok;
        }
        return false;
      }
      if (path === "/api/kh-goi" && method === "POST") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen dung module Quan ly ho so KH", 403);
        await ensureKhGoiTable(env);
        const ct = request.headers.get("content-type") || "";
        if (!ct.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const soThueBao = toText(fd.get("so_thue_bao")).replace(/\D/g, "");
        const giaoDich = toText(fd.get("giao_dich"));
        const goiCu = toText(fd.get("goi_cu"));
        const goiMoi = toText(fd.get("goi_moi"));
        const ghiChu = toText(fd.get("ghi_chu"));
        if (!/^\d{10}$/.test(soThueBao)) return err("So thue bao phai la 10 chu so", 422);
        if (!KG_GIAO_DICH.includes(giaoDich)) return err("Giao dich thuc hien khong hop le", 422);
        if (giaoDich !== "Đăng ký mới" && !goiCu) return err("Thieu goi cuoc dang su dung", 422);
        if (giaoDich !== "Hủy gói" && !goiMoi) return err("Thieu goi cuoc dang ky/chuyen doi", 422);
        const fPhieu = fd.get("phieu");
        if (!fPhieu || !fPhieu.size) return err("Chua co anh phieu yeu cau", 422);
        if (!ghiChu) return err("Thieu ghi chu", 422);
        const fe = khSimFileError("phieu yeu cau", fPhieu, false);
        if (fe) return err(fe, 422);
        const phieuKey = await putKhGoiFile(env, "phieu", fPhieu);
        let donViTen = "";
        if (me.don_vi_id) {
          const dv = await env.DB.prepare("SELECT ten_don_vi FROM don_vi WHERE id = ?").bind(me.don_vi_id).first();
          if (dv) donViTen = dv.ten_don_vi || "";
        }
        const r = await env.DB.prepare(
          "INSERT INTO kh_goi_requests (so_thue_bao, giao_dich, goi_cu, goi_moi, phieu_key, ghi_chu, created_by, created_by_ten, ma_hrm, don_vi_id, don_vi_ten, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)"
        ).bind(soThueBao, giaoDich, goiCu || null, goiMoi || null, phieuKey, ghiChu, me.id, me.ho_ten, (me.ma_hrm || me.ma_nhan_vien || ""), me.don_vi_id || null, donViTen, saigonNow(), saigonNow()).run();
        notifyKhNew(env, ctx, { title: "📁 Hồ sơ KH mới: đăng ký gói cước", body: (me.ho_ten || "NVKD") + " vừa gửi phiếu " + giaoDich.toLowerCase() + " — " + soThueBao, url: "/?panel=panel-kh-goi", creatorId: me.id });
        return json({ ok: true, id: r.meta.last_row_id });
      }
      if (path === "/api/kh-goi" && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhGoiTable(env);
        const thang = url.searchParams.get("thang") || saigonNow().slice(0, 7);
        if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(thang)) return err("Thang khong hop le (YYYY-MM)", 422);
        const limit = Math.min(200, Number(url.searchParams.get("limit")) || 100);
        let sql = "SELECT k.id, k.so_thue_bao, k.giao_dich, k.goi_cu, k.goi_moi, k.ghi_chu, k.created_by, k.created_by_ten, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, k.don_vi_id, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten, k.created_at, k.updated_at FROM kh_goi_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id)";
        const where = ["substr(k.created_at, 1, 7) = ?"];
        let binds = [thang];
        if (!isPrivileged && !isLeaderLike) {
          where.push("k.created_by = ?");
          binds.push(me.id);
        } else if (!isPrivileged && isLeaderLike) {
          where.push("(k.don_vi_id IS NULL OR k.don_vi_id IN (SELECT id FROM subtree))");
          binds.unshift(me.don_vi_id);
          sql = unitSubtreeCTE() + " " + sql;
        }
        sql += " WHERE " + where.join(" AND ") + " ORDER BY k.id DESC LIMIT ?";
        binds.push(limit);
        const res = await env.DB.prepare(sql).bind(...binds).all();
        return json({ ok: true, rows: res.results || [], thang });
      }
      if (kgMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhGoiTable(env);
        const rec = await env.DB.prepare(KG_SELECT + " WHERE k.id = ?").bind(Number(kgMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!(await kgCanView(rec))) return err("Phieu khong thuoc pham vi cua ban", 403);
        return json({ ok: true, row: rec });
      }
      if (kgFileMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhGoiTable(env);
        const rec = await env.DB.prepare(KG_SELECT + " WHERE k.id = ?").bind(Number(kgFileMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!(await kgCanView(rec))) return err("Phieu khong thuoc pham vi cua ban", 403);
        const slot = url.searchParams.get("slot") || "phieu";
        if (slot !== "phieu") return err("Slot file khong hop le", 422);
        const key = rec.phieu_key;
        if (!key) return err("Phieu chua co file dinh kem", 404);
        const obj = await env.ANH.get(key);
        if (!obj) return err("Khong tim thay file tren kho luu tru", 404);
        const headers = new Headers();
        obj.writeHttpMetadata(headers);
        headers.set("Cache-Control", "no-store");
        headers.set("Access-Control-Allow-Origin", "*");
        return new Response(obj.body, { headers });
      }
      if (kgMauMatch && method === "POST") {
        if (!isAdminLike) return err("Chi admin moi duoc upload mau phieu", 403);
        if (kgMauMatch[1] !== "phieu") return err("Loai mau khong hop le", 422);
        await ensureKhGoiMauTable(env);
        const ct = request.headers.get("content-type") || "";
        if (!ct.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const f = fd.get("mau");
        if (!f || !f.size) return err("Chua chon file mau", 422);
        const mExt = String(f.name || "").split(".").pop().toLowerCase();
        const mOk = f.type === "application/pdf" || f.type === "application/vnd.openxmlformats-officedocument.wordprocessingml.document" || f.type === "application/msword" || mExt === "pdf" || mExt === "docx" || mExt === "doc";
        if (!mOk) return err("Mau phieu chi nhan file PDF hoac Docx", 422);
        if (f.size > 10 * 1024 * 1024) return err("File mau vuot qua 10MB", 422);
        const key = await putKhGoiMau(env, kgMauMatch[1], f);
        const old = await env.DB.prepare("SELECT r2_key FROM kh_goi_templates WHERE loai = ?").bind(kgMauMatch[1]).first();
        if (old && old.r2_key && old.r2_key !== key && env.ANH) { try { await env.ANH.delete(old.r2_key); } catch (e) { /* bo qua */ } }
        await env.DB.prepare("INSERT INTO kh_goi_templates (loai, r2_key, ten_file, mime, updated_by, updated_at) VALUES (?,?,?,?,?,?) ON CONFLICT(loai) DO UPDATE SET r2_key = excluded.r2_key, ten_file = excluded.ten_file, mime = excluded.mime, updated_by = excluded.updated_by, updated_at = excluded.updated_at").bind(kgMauMatch[1], key, f.name || "", f.type || "", me.id, saigonNow()).run();
        return json({ ok: true, ten_file: f.name || "" });
      }
      if (path === "/api/kh-goi/mau" && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhGoiMauTable(env);
        const res = await env.DB.prepare("SELECT loai, ten_file, updated_at FROM kh_goi_templates").all();
        const out = { phieu: null };
        for (const r of (res.results || [])) out[r.loai] = { ten_file: r.ten_file || "", updated_at: r.updated_at || "" };
        return json({ ok: true, mau: out });
      }
      if (kgMauMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        if (kgMauMatch[1] !== "phieu") return err("Loai mau khong hop le", 422);
        await ensureKhGoiMauTable(env);
        const tpl = await env.DB.prepare("SELECT r2_key, ten_file, mime FROM kh_goi_templates WHERE loai = ?").bind(kgMauMatch[1]).first();
        if (!tpl || !tpl.r2_key) return err("Chua co mau phieu nay — vui long lien he admin de upload mau", 404);
        if (!env.ANH) return err("Chua cau hinh R2 Object Storage", 501);
        const obj = await env.ANH.get(tpl.r2_key);
        if (!obj) return err("Khong tim thay file mau", 404);
        const headers = new Headers();
        obj.writeHttpMetadata(headers);
        headers.set("Cache-Control", "no-store");
        headers.set("Access-Control-Allow-Origin", "*");
        headers.set("Content-Disposition", 'attachment; filename="' + String(tpl.ten_file || "mau").replace(/"/g, "") + '"');
        return new Response(obj.body, { headers });
      }
      const khhMatch = path.match(/^\/api\/kh-huycombo\/(\d+)$/);
      const khhFileMatch = path.match(/^\/api\/kh-huycombo\/(\d+)\/file$/);
      const khhTraLaiMatch = path.match(/^\/api\/kh-huycombo\/(\d+)\/tra-lai$/);
      const khhXuLyMatch = path.match(/^\/api\/kh-huycombo\/(\d+)\/xu-ly$/);
      const KHH_SELECT = "SELECT k.id, k.account_fibervnn, k.sdt_chu_nhom, k.ten_goi_cuoc, k.ngay_ket_goi, k.noi_dung_de_nghi, k.phieu_key, k.trang_thai, k.tra_lai_ghi_chu, k.ket_qua_xu_ly, k.created_by, k.created_by_ten, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, k.don_vi_id, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten, k.created_at, k.updated_at FROM kh_huycombo_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id)";
      // Pham vi xem phieu huy Home Combo (giong thay SIM / cap lai so / TTTB / goi cuoc):
      // admin/subadmin xem het; lanh dao xem cay don vi minh (ke ca ho so
      // admin tao, don_vi NULL); nhan su khac chi xem ho so minh gui.
      async function khhCanView(rec) {
        if (isPrivileged) return true;
        if (rec.created_by === me.id) return true;
        if (isLeaderLike && me.don_vi_id) {
          const ok = await env.DB.prepare(unitSubtreeCTE() + " SELECT 1 FROM kh_huycombo_requests WHERE id = ? AND (don_vi_id IS NULL OR don_vi_id IN (SELECT id FROM subtree))").bind(me.don_vi_id, rec.id).first();
          return !!ok;
        }
        return false;
      }
      if (path === "/api/kh-huycombo" && method === "POST") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen dung module Quan ly ho so KH", 403);
        await ensureKhHuyComboTable(env);
        const ct = request.headers.get("content-type") || "";
        if (!ct.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const account = toText(fd.get("account_fibervnn"));
        const sdtChuNhom = toText(fd.get("sdt_chu_nhom")).replace(/\D/g, "");
        const tenGoi = toText(fd.get("ten_goi_cuoc"));
        const ngayKet = toText(fd.get("ngay_ket_goi"));
        const noiDung = toText(fd.get("noi_dung_de_nghi"));
        if (!account) return err("Thieu Account FiberVNN", 422);
        if (!/^0\d{9}$/.test(sdtChuNhom)) return err("So thue bao chu nhom phai la so di dong 10 chu so, bat dau bang 0", 422);
        if (!tenGoi) return err("Thieu ten goi cuoc", 422);
        if (!/^\d{4}-\d{2}-\d{2}$/.test(ngayKet) || isNaN(Date.parse(ngayKet))) return err("Ngay ket goi khong hop le", 422);
        const fPhieu = fd.get("phieu");
        if (!fPhieu || !fPhieu.size) return err("Chua co anh phieu yeu cau", 422);
        if (!noiDung) return err("Thieu noi dung de nghi", 422);
        const fe = khSimFileError("phieu yeu cau", fPhieu, false);
        if (fe) return err(fe, 422);
        const phieuKey = await putKhHuyComboFile(env, "phieu", fPhieu);
        let donViTen = "";
        if (me.don_vi_id) {
          const dv = await env.DB.prepare("SELECT ten_don_vi FROM don_vi WHERE id = ?").bind(me.don_vi_id).first();
          if (dv) donViTen = dv.ten_don_vi || "";
        }
        const r = await env.DB.prepare(
          "INSERT INTO kh_huycombo_requests (account_fibervnn, sdt_chu_nhom, ten_goi_cuoc, ngay_ket_goi, noi_dung_de_nghi, phieu_key, trang_thai, created_by, created_by_ten, ma_hrm, don_vi_id, don_vi_ten, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
        ).bind(account, sdtChuNhom, tenGoi, ngayKet, noiDung, phieuKey, "CHO_XU_LY", me.id, me.ho_ten, (me.ma_hrm || me.ma_nhan_vien || ""), me.don_vi_id || null, donViTen, saigonNow(), saigonNow()).run();
        notifyKhNew(env, ctx, { title: "📁 Hồ sơ KH mới: hủy Home Combo", body: (me.ho_ten || "NVKD") + " vừa gửi phiếu hủy Home Combo — Account " + account + " (" + sdtChuNhom + ")", url: "/?panel=panel-kh-huycombo", creatorId: me.id });
        return json({ ok: true, id: r.meta.last_row_id });
      }
      if (path === "/api/kh-huycombo" && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhHuyComboTable(env);
        const thang = url.searchParams.get("thang") || saigonNow().slice(0, 7);
        if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(thang)) return err("Thang khong hop le (YYYY-MM)", 422);
        const limit = Math.min(200, Number(url.searchParams.get("limit")) || 100);
        let sql = "SELECT k.id, k.account_fibervnn, k.sdt_chu_nhom, k.ten_goi_cuoc, k.ngay_ket_goi, k.trang_thai, k.created_by, k.created_by_ten, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, k.don_vi_id, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten, k.created_at, k.updated_at FROM kh_huycombo_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id)";
        const where = ["substr(k.created_at, 1, 7) = ?"];
        let binds = [thang];
        if (!isPrivileged && !isLeaderLike) {
          where.push("k.created_by = ?");
          binds.push(me.id);
        } else if (!isPrivileged && isLeaderLike) {
          where.push("(k.don_vi_id IS NULL OR k.don_vi_id IN (SELECT id FROM subtree))");
          binds.unshift(me.don_vi_id);
          sql = unitSubtreeCTE() + " " + sql;
        }
        sql += " WHERE " + where.join(" AND ") + " ORDER BY k.id DESC LIMIT ?";
        binds.push(limit);
        const res = await env.DB.prepare(sql).bind(...binds).all();
        return json({ ok: true, rows: res.results || [], thang });
      }
      if (khhMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhHuyComboTable(env);
        const rec = await env.DB.prepare(KHH_SELECT + " WHERE k.id = ?").bind(Number(khhMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!(await khhCanView(rec))) return err("Phieu khong thuoc pham vi cua ban", 403);
        return json({ ok: true, row: rec });
      }
      if (khhFileMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhHuyComboTable(env);
        const rec = await env.DB.prepare(KHH_SELECT + " WHERE k.id = ?").bind(Number(khhFileMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!(await khhCanView(rec))) return err("Phieu khong thuoc pham vi cua ban", 403);
        const slot = url.searchParams.get("slot") || "phieu";
        if (slot !== "phieu") return err("Slot file khong hop le", 422);
        const key = rec.phieu_key;
        if (!key) return err("Phieu chua co file dinh kem", 404);
        const obj = await env.ANH.get(key);
        if (!obj) return err("Khong tim thay file tren kho luu tru", 404);
        const headers = new Headers();
        obj.writeHttpMetadata(headers);
        headers.set("Cache-Control", "no-store");
        headers.set("Access-Control-Allow-Origin", "*");
        return new Response(obj.body, { headers });
      }
      if (khhTraLaiMatch && method === "POST") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        if (!isAdminLike && !me.can_duyet_khoso) return err("Chi admin hoac tai khoan duoc duyet moi duoc tra lai phieu", 403);
        await ensureKhHuyComboTable(env);
        const rec = await env.DB.prepare(KHH_SELECT + " WHERE k.id = ?").bind(Number(khhTraLaiMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!(await khhCanView(rec))) return err("Phieu khong thuoc pham vi cua ban", 403);
        if (rec.trang_thai !== "CHO_XU_LY") return err("Chi tra lai duoc phieu dang cho xu ly", 422);
        let body = {};
        try { body = await request.json(); } catch (e) { /* bo qua */ }
        const ghiChu = toText(body.ghi_chu);
        if (!ghiChu) return err("Bat buoc nhap noi dung ghi chu khi tra lai phieu", 422);
        await env.DB.prepare("UPDATE kh_huycombo_requests SET trang_thai = 'TRA_LAI', tra_lai_ghi_chu = ?, updated_at = ? WHERE id = ?").bind(ghiChu, saigonNow(), rec.id).run();
        return json({ ok: true });
      }
      if (khhXuLyMatch && method === "POST") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        if (!isAdminLike && !me.can_duyet_khoso) return err("Chi admin hoac tai khoan duoc duyet moi duoc xu ly phieu", 403);
        await ensureKhHuyComboTable(env);
        const rec = await env.DB.prepare(KHH_SELECT + " WHERE k.id = ?").bind(Number(khhXuLyMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!(await khhCanView(rec))) return err("Phieu khong thuoc pham vi cua ban", 403);
        if (rec.trang_thai !== "CHO_XU_LY") return err("Chi xu ly duoc phieu dang cho xu ly", 422);
        let body = {};
        try { body = await request.json(); } catch (e) { /* bo qua */ }
        const ketQua = toText(body.ket_qua);
        if (!ketQua) return err("Bat buoc nhap noi dung ket qua da xu ly", 422);
        await env.DB.prepare("UPDATE kh_huycombo_requests SET trang_thai = 'DA_XU_LY', ket_qua_xu_ly = ?, updated_at = ? WHERE id = ?").bind(ketQua, saigonNow(), rec.id).run();
        return json({ ok: true });
      }
      if (khhMatch && method === "PUT") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen dung module Quan ly ho so KH", 403);
        await ensureKhHuyComboTable(env);
        const rec = await env.DB.prepare(KHH_SELECT + " WHERE k.id = ?").bind(Number(khhMatch[1])).first();
        if (!rec) return err("Khong tim thay phieu", 404);
        if (!isAdminLike && rec.created_by !== me.id) return err("Chi nguoi gui phieu hoac admin moi duoc sua", 403);
        if (rec.trang_thai !== "TRA_LAI") return err("Phieu chua duoc tra lai de sua", 422);
        const ct2 = request.headers.get("content-type") || "";
        if (!ct2.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const account = toText(fd.get("account_fibervnn"));
        const sdtChuNhom = toText(fd.get("sdt_chu_nhom")).replace(/\D/g, "");
        const tenGoi = toText(fd.get("ten_goi_cuoc"));
        const ngayKet = toText(fd.get("ngay_ket_goi"));
        const noiDung = toText(fd.get("noi_dung_de_nghi"));
        if (!account) return err("Thieu Account FiberVNN", 422);
        if (!/^0\d{9}$/.test(sdtChuNhom)) return err("So thue bao chu nhom phai la so di dong 10 chu so, bat dau bang 0", 422);
        if (!tenGoi) return err("Thieu ten goi cuoc", 422);
        if (!/^\d{4}-\d{2}-\d{2}$/.test(ngayKet) || isNaN(Date.parse(ngayKet))) return err("Ngay ket goi khong hop le", 422);
        if (!noiDung) return err("Thieu noi dung de nghi", 422);
        const fPhieu = fd.get("phieu");
        const hasNew = (f) => !!(f && f.size);
        if (!hasNew(fPhieu) && !rec.phieu_key) return err("Chua co anh phieu yeu cau", 422);
        if (hasNew(fPhieu)) {
          const fe = khSimFileError("phieu yeu cau", fPhieu, false);
          if (fe) return err(fe, 422);
        }
        let phieuKey = rec.phieu_key;
        if (hasNew(fPhieu)) {
          phieuKey = await putKhHuyComboFile(env, "phieu", fPhieu);
          if (rec.phieu_key && env.ANH) { try { await env.ANH.delete(rec.phieu_key); } catch (e) { /* bo qua */ } }
        }
        await env.DB.prepare(
          "UPDATE kh_huycombo_requests SET account_fibervnn = ?, sdt_chu_nhom = ?, ten_goi_cuoc = ?, ngay_ket_goi = ?, noi_dung_de_nghi = ?, phieu_key = ?, updated_at = ?, trang_thai = 'CHO_XU_LY', tra_lai_ghi_chu = NULL WHERE id = ?"
        ).bind(account, sdtChuNhom, tenGoi, ngayKet, noiDung, phieuKey, saigonNow(), rec.id).run();
        return json({ ok: true, id: rec.id });
      }
      // ---- Ho so de nghi gan WL MyVNPT (08/12/2026) ----
      const kwMatch = path.match(/^\/api\/kh-wl\/(\d+)$/);
      const kwFileMatch = path.match(/^\/api\/kh-wl\/(\d+)\/file$/);
      const kwReqMatch = path.match(/^\/api\/kh-wl\/(\d+)\/yeu-cau-cap-nhat$/);
      const kwXuLyMatch = path.match(/^\/api\/kh-wl\/(\d+)\/xu-ly$/);
      const kwMauMatch = path.match(/^\/api\/kh-wl\/mau\/([a-z]+)$/);
      const KW_SELECT = "SELECT k.id, k.ho_ten_nvkd, k.ma_hrm_nvkd, k.ds_so_thue_bao, k.so_thue_bao, k.ten_thue_bao, k.so_giay_to, k.ngay_hoa_mang, k.ghi_chu, k.ccbs_key, k.phieu_key, k.cam_ket, k.needs_update, k.trang_thai, k.ket_qua_xu_ly, k.yeu_cau_ghi_chu, k.created_by, k.created_by_ten, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, k.don_vi_id, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten, k.created_at, k.updated_at FROM kh_wl_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id)";
      // Pham vi xem ho so WL (giong thay SIM / cap lai so / TTTB / goi cuoc /
      // huy Home Combo): admin/subadmin xem het; lanh dao xem cay don vi
      // minh (ke ca ho so admin tao, don_vi NULL); nhan su khac chi xem
      // ho so minh gui.
      async function kwCanView(rec) {
        if (isPrivileged) return true;
        if (rec.created_by === me.id) return true;
        if (isLeaderLike && me.don_vi_id) {
          const ok = await env.DB.prepare(unitSubtreeCTE() + " SELECT 1 FROM kh_wl_requests WHERE id = ? AND (don_vi_id IS NULL OR don_vi_id IN (SELECT id FROM subtree))").bind(me.don_vi_id, rec.id).first();
          return !!ok;
        }
        return false;
      }
      if (path === "/api/kh-wl" && method === "POST") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen dung module Quan ly ho so KH", 403);
        await ensureKhWlTable(env);
        const ct = request.headers.get("content-type") || "";
        if (!ct.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        // Doi form 08/12/2026: bo SDT don le / ho ten TB / CCCD / ngay hoa
        // mang / anh CCBS; them ho ten + ma HRM NVKD de nghi + danh sach so
        // (cac so cach nhau bang dau phay). Cac cot cu giu lai (rong) de
        // ho so cu van doc duoc; bang cu co NOT NULL o cot cu nen INSERT
        // van truyen "" cho 4 cot do.
        const hoTenNvkd = toText(fd.get("ho_ten_nvkd"));
        const maHrmNvkd = toText(fd.get("ma_hrm_nvkd"));
        const ds = kwParseDsSdt(fd.get("ds_so_thue_bao"));
        const camKet = fd.get("cam_ket") === "1";
        if (!hoTenNvkd) return err("Thieu ho ten NVKD de nghi", 422);
        if (!maHrmNvkd) return err("Thieu ma HRM NVKD de nghi", 422);
        if (!ds.nums.length) return err("Chua nhap danh sach so thue bao de nghi gan WL", 422);
        if (ds.bad.length) return err("So thue bao khong hop le (phai du 10 chu so, bat dau bang 0): " + ds.bad.slice(0, 5).join(", "), 422);
        if (!camKet) return err("Chua tich cam ket chiu trach nhiem ve ho so", 422);
        const fPhieu = fd.get("phieu");
        if (!fPhieu || !fPhieu.size) return err("Chua co anh phieu de nghi", 422);
        const fe2 = khSimFileError("anh phieu de nghi", fPhieu, false);
        if (fe2) return err(fe2, 422);
        const phieuKey = await putKhWlFile(env, "phieu", fPhieu);
        let donViTen = "";
        if (me.don_vi_id) {
          const dv = await env.DB.prepare("SELECT ten_don_vi FROM don_vi WHERE id = ?").bind(me.don_vi_id).first();
          if (dv) donViTen = dv.ten_don_vi || "";
        }
        const dsStr = ds.nums.join(", ");
        const r = await env.DB.prepare(
          "INSERT INTO kh_wl_requests (ho_ten_nvkd, ma_hrm_nvkd, ds_so_thue_bao, so_thue_bao, ten_thue_bao, so_giay_to, ngay_hoa_mang, ghi_chu, ccbs_key, phieu_key, cam_ket, trang_thai, created_by, created_by_ten, ma_hrm, don_vi_id, don_vi_ten, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
        ).bind(hoTenNvkd, maHrmNvkd, dsStr, "", "", "", "", "", null, phieuKey, 1, "CHO_XU_LY", me.id, me.ho_ten, (me.ma_hrm || me.ma_nhan_vien || ""), me.don_vi_id || null, donViTen, saigonNow(), saigonNow()).run();
        notifyKhNew(env, ctx, { title: "📁 Hồ sơ KH mới: gán WL MyVNPT", body: (hoTenNvkd || me.ho_ten || "NVKD") + " vừa gửi hồ sơ đề nghị gán WL MyVNPT — " + ds.nums.length + " số thuê bao", url: "/?panel=panel-kh-wl", creatorId: me.id });
        return json({ ok: true, id: r.meta.last_row_id });
      }
      if (path === "/api/kh-wl" && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhWlTable(env);
        const thang = url.searchParams.get("thang") || saigonNow().slice(0, 7);
        if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(thang)) return err("Thang khong hop le (YYYY-MM)", 422);
        const limit = Math.min(200, Number(url.searchParams.get("limit")) || 100);
        let sql = "SELECT k.id, k.ho_ten_nvkd, k.ma_hrm_nvkd, k.ds_so_thue_bao, k.so_thue_bao, k.needs_update, k.trang_thai, k.created_by, k.created_by_ten, COALESCE(NULLIF(k.ma_hrm, ''), NULLIF(u.ma_hrm, ''), NULLIF(u.ma_nhan_vien, ''), '') AS ma_hrm, k.don_vi_id, COALESCE(NULLIF(k.don_vi_ten, ''), d.ten_don_vi, '') AS don_vi_ten, k.created_at, k.updated_at FROM kh_wl_requests k LEFT JOIN nguoi_dung u ON u.id = k.created_by LEFT JOIN don_vi d ON d.id = COALESCE(k.don_vi_id, u.don_vi_id)";
        const where = ["substr(k.created_at, 1, 7) = ?"];
        let binds = [thang];
        if (!isPrivileged && !isLeaderLike) {
          where.push("k.created_by = ?");
          binds.push(me.id);
        } else if (!isPrivileged && isLeaderLike) {
          where.push("(k.don_vi_id IS NULL OR k.don_vi_id IN (SELECT id FROM subtree))");
          binds.unshift(me.don_vi_id);
          sql = unitSubtreeCTE() + " " + sql;
        }
        sql += " WHERE " + where.join(" AND ") + " ORDER BY k.id DESC LIMIT ?";
        binds.push(limit);
        const res = await env.DB.prepare(sql).bind(...binds).all();
        return json({ ok: true, rows: res.results || [], thang });
      }
      if (kwMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhWlTable(env);
        const rec = await env.DB.prepare(KW_SELECT + " WHERE k.id = ?").bind(Number(kwMatch[1])).first();
        if (!rec) return err("Khong tim thay ho so", 404);
        if (!(await kwCanView(rec))) return err("Ho so khong thuoc pham vi cua ban", 403);
        return json({ ok: true, row: rec });
      }
      if (kwFileMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhWlTable(env);
        const rec = await env.DB.prepare(KW_SELECT + " WHERE k.id = ?").bind(Number(kwFileMatch[1])).first();
        if (!rec) return err("Khong tim thay ho so", 404);
        if (!(await kwCanView(rec))) return err("Ho so khong thuoc pham vi cua ban", 403);
        const slot = url.searchParams.get("slot") || "phieu";
        if (slot !== "ccbs" && slot !== "phieu") return err("Slot file khong hop le", 422);
        const key = slot === "ccbs" ? rec.ccbs_key : rec.phieu_key;
        if (!key) return err("Ho so chua co file dinh kem", 404);
        const obj = await env.ANH.get(key);
        if (!obj) return err("Khong tim thay file tren kho luu tru", 404);
        const headers = new Headers();
        obj.writeHttpMetadata(headers);
        headers.set("Cache-Control", "no-store");
        headers.set("Access-Control-Allow-Origin", "*");
        return new Response(obj.body, { headers });
      }
      if (kwReqMatch && method === "POST") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen dung module Quan ly ho so KH", 403);
        if (!isAdminLike && !me.can_duyet_khoso) return err("Chi admin hoac tai khoan duoc duyet moi duoc yeu cau cap nhat ho so", 403);
        await ensureKhWlTable(env);
        const rec = await env.DB.prepare(KW_SELECT + " WHERE k.id = ?").bind(Number(kwReqMatch[1])).first();
        if (!rec) return err("Khong tim thay ho so", 404);
        if (!(await kwCanView(rec))) return err("Ho so khong thuoc pham vi cua ban", 403);
        if (rec.trang_thai === "DA_XU_LY") return err("Ho so da duoc xu ly, khong the yeu cau cap nhat lai", 422);
        let body = {};
        try { body = await request.json(); } catch (e) { /* bo qua */ }
        const ghiChu = toText(body.ghi_chu);
        if (!ghiChu) return err("Bat buoc nhap noi dung yeu cau cap nhat lai ho so", 422);
        await env.DB.prepare("UPDATE kh_wl_requests SET needs_update = 1, yeu_cau_ghi_chu = ?, updated_at = ? WHERE id = ?").bind(ghiChu, saigonNow(), rec.id).run();
        return json({ ok: true });
      }
      if (kwXuLyMatch && method === "POST") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        if (!isAdminLike && !me.can_duyet_khoso) return err("Chi admin hoac tai khoan duoc duyet moi duoc xu ly ho so", 403);
        await ensureKhWlTable(env);
        const rec = await env.DB.prepare(KW_SELECT + " WHERE k.id = ?").bind(Number(kwXuLyMatch[1])).first();
        if (!rec) return err("Khong tim thay ho so", 404);
        if (!(await kwCanView(rec))) return err("Ho so khong thuoc pham vi cua ban", 403);
        if (rec.trang_thai !== "CHO_XU_LY" || rec.needs_update) return err("Chi xu ly duoc ho so dang cho xu ly", 422);
        let body = {};
        try { body = await request.json(); } catch (e) { /* bo qua */ }
        const ketQua = toText(body.ket_qua);
        if (!ketQua) return err("Bat buoc nhap noi dung ket qua da xu ly", 422);
        await env.DB.prepare("UPDATE kh_wl_requests SET trang_thai = 'DA_XU_LY', ket_qua_xu_ly = ?, updated_at = ? WHERE id = ?").bind(ketQua, saigonNow(), rec.id).run();
        return json({ ok: true });
      }
      if (kwMatch && method === "PUT") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen dung module Quan ly ho so KH", 403);
        await ensureKhWlTable(env);
        const rec = await env.DB.prepare(KW_SELECT + " WHERE k.id = ?").bind(Number(kwMatch[1])).first();
        if (!rec) return err("Khong tim thay ho so", 404);
        if (!isAdminLike && rec.created_by !== me.id) return err("Chi nguoi gui phieu hoac admin moi duoc sua", 403);
        if (!rec.needs_update) return err("Ho so chua duoc yeu cau cap nhat lai", 422);
        const ct2 = request.headers.get("content-type") || "";
        if (!ct2.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const hoTenNvkd = toText(fd.get("ho_ten_nvkd"));
        const maHrmNvkd = toText(fd.get("ma_hrm_nvkd"));
        const ds = kwParseDsSdt(fd.get("ds_so_thue_bao"));
        const camKet = fd.get("cam_ket") === "1";
        if (!hoTenNvkd) return err("Thieu ho ten NVKD de nghi", 422);
        if (!maHrmNvkd) return err("Thieu ma HRM NVKD de nghi", 422);
        if (!ds.nums.length) return err("Chua nhap danh sach so thue bao de nghi gan WL", 422);
        if (ds.bad.length) return err("So thue bao khong hop le (phai du 10 chu so, bat dau bang 0): " + ds.bad.slice(0, 5).join(", "), 422);
        if (!camKet) return err("Chua tich cam ket chiu trach nhiem ve ho so", 422);
        const fPhieu = fd.get("phieu");
        const hasNew = (f) => !!(f && f.size);
        if (!hasNew(fPhieu) && !rec.phieu_key) return err("Chua co anh phieu de nghi", 422);
        if (hasNew(fPhieu)) {
          const fe = khSimFileError("anh phieu de nghi", fPhieu, false);
          if (fe) return err(fe, 422);
        }
        let phieuKey = rec.phieu_key;
        if (hasNew(fPhieu)) {
          phieuKey = await putKhWlFile(env, "phieu", fPhieu);
          if (rec.phieu_key && env.ANH) { try { await env.ANH.delete(rec.phieu_key); } catch (e) { /* bo qua */ } }
        }
        await env.DB.prepare(
          "UPDATE kh_wl_requests SET ho_ten_nvkd = ?, ma_hrm_nvkd = ?, ds_so_thue_bao = ?, phieu_key = ?, cam_ket = 1, needs_update = 0, yeu_cau_ghi_chu = NULL, updated_at = ? WHERE id = ?"
        ).bind(hoTenNvkd, maHrmNvkd, ds.nums.join(", "), phieuKey, saigonNow(), rec.id).run();
        return json({ ok: true, id: rec.id });
      }
      if (kwMauMatch && method === "POST") {
        if (!isAdminLike) return err("Chi admin moi duoc upload mau phieu", 403);
        if (kwMauMatch[1] !== "phieu") return err("Loai mau khong hop le", 422);
        await ensureKhWlMauTable(env);
        const ct = request.headers.get("content-type") || "";
        if (!ct.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const f = fd.get("mau");
        if (!f || !f.size) return err("Chua chon file mau", 422);
        const key = await putKhWlMau(env, kwMauMatch[1], f);
        const old = await env.DB.prepare("SELECT r2_key FROM kh_wl_templates WHERE loai = ?").bind(kwMauMatch[1]).first();
        if (old && old.r2_key && env.ANH) { try { await env.ANH.delete(old.r2_key); } catch (e) { /* bo qua */ } }
        await env.DB.prepare("INSERT INTO kh_wl_templates (loai, r2_key, ten_file, mime, updated_by, updated_at) VALUES (?,?,?,?,?,?) ON CONFLICT(loai) DO UPDATE SET r2_key = excluded.r2_key, ten_file = excluded.ten_file, mime = excluded.mime, updated_by = excluded.updated_by, updated_at = excluded.updated_at").bind(kwMauMatch[1], key, f.name || "", f.type || "", me.id, saigonNow()).run();
        return json({ ok: true, ten_file: f.name || "" });
      }
      if (path === "/api/kh-wl/mau" && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        await ensureKhWlMauTable(env);
        const res = await env.DB.prepare("SELECT loai, ten_file, updated_at FROM kh_wl_templates").all();
        const mau = {};
        (res.results || []).forEach((r) => { mau[r.loai] = { ten_file: r.ten_file, updated_at: r.updated_at }; });
        return json({ ok: true, mau });
      }
      if (kwMauMatch && method === "GET") {
        if (!hasModule(me, "khoso")) return err("Tai khoan khong co quyen xem ho so KH", 403);
        if (kwMauMatch[1] !== "phieu") return err("Loai mau khong hop le", 422);
        await ensureKhWlMauTable(env);
        const tpl = await env.DB.prepare("SELECT r2_key, ten_file, mime FROM kh_wl_templates WHERE loai = ?").bind(kwMauMatch[1]).first();
        if (!tpl || !tpl.r2_key) return err("Chua co mau phieu nay", 404);
        if (!env.ANH) return err("Chua cau hinh R2 Object Storage", 501);
        const obj = await env.ANH.get(tpl.r2_key);
        if (!obj) return err("Khong tim thay file mau", 404);
        const headers = new Headers();
        obj.writeHttpMetadata(headers);
        headers.set("Cache-Control", "no-store");
        headers.set("Access-Control-Allow-Origin", "*");
        headers.set("Content-Disposition", 'attachment; filename="' + String(tpl.ten_file || "mau").replace(/"/g, "") + '"');
        return new Response(obj.body, { headers });
      }
      const TV_LOAI = ["didong", "brcd"];
      const tvMatch = path.match(/^\/api\/thu-vien\/(\d+)$/);
      const tvFileMatch = path.match(/^\/api\/thu-vien\/(\d+)\/file$/);
      if (path === "/api/thu-vien" && method === "POST") {
        if (!isAdminLike) return err("Chi admin moi duoc upload mau bieu", 403);
        await ensureThuVienTable(env);
        const ct = request.headers.get("content-type") || "";
        if (!ct.includes("multipart/form-data")) return err("Du lieu gui len phai la multipart", 422);
        const fd = await request.formData();
        const loai = toText(fd.get("loai"));
        if (!TV_LOAI.includes(loai)) return err("Loai thu vien khong hop le", 422);
        const ma = toText(fd.get("ma"));
        const ten = toText(fd.get("ten"));
        if (!ma) return err("Chua nhap ma bieu mau", 422);
        if (!ten) return err("Chua nhap ten bieu mau", 422);
        const f = fd.get("file");
        if (!f || !f.size) return err("Chua chon file mau bieu", 422);
        const fExt = String(f.name || "").split(".").pop().toLowerCase();
        if (!["pdf", "docx", "doc", "xlsx", "xls"].includes(fExt)) return err("Mau bieu chi nhan file PDF, Word hoac Excel", 422);
        if (f.size > 10 * 1024 * 1024) return err("File mau bieu vuot qua 10MB", 422);
        const key = await putThuVienFile(env, loai, f);
        try {
          const r = await env.DB.prepare("INSERT INTO thu_vien_bieu_mau (loai, ma, ten, r2_key, ten_file, mime, kich_thuoc, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)").bind(loai, ma, ten, key, f.name || "", f.type || "", f.size, me.id, saigonNow(), saigonNow()).run();
          return json({ ok: true, id: r.meta.last_row_id });
        } catch (e) {
          if (env.ANH) { try { await env.ANH.delete(key); } catch (e2) { /* bo qua */ } }
          if (String(e.message || "").includes("UNIQUE")) return err("Ma bieu mau nay da ton tai trong thu vien", 409);
          throw e;
        }
      }
      if (path === "/api/thu-vien" && method === "GET") {
        if (!hasModule(me, "thuvien")) return err("Tai khoan khong co quyen xem Thu vien bieu mau", 403);
        const loai = url.searchParams.get("loai") || "";
        if (!TV_LOAI.includes(loai)) return err("Loai thu vien khong hop le", 422);
        await ensureThuVienTable(env);
        const res = await env.DB.prepare("SELECT id, loai, ma, ten, ten_file, mime, kich_thuoc, created_at, updated_at FROM thu_vien_bieu_mau WHERE loai = ? ORDER BY ma").bind(loai).all();
        return json({ ok: true, rows: res.results || [] });
      }
      if (tvFileMatch && method === "GET") {
        if (!hasModule(me, "thuvien")) return err("Tai khoan khong co quyen xem Thu vien bieu mau", 403);
        await ensureThuVienTable(env);
        const rec = await env.DB.prepare("SELECT r2_key, ten_file, mime FROM thu_vien_bieu_mau WHERE id = ?").bind(Number(tvFileMatch[1])).first();
        if (!rec || !rec.r2_key) return err("Khong tim thay file mau bieu", 404);
        if (!env.ANH) return err("Chua cau hinh R2 Object Storage", 501);
        const obj = await env.ANH.get(rec.r2_key);
        if (!obj) return err("Khong tim thay file mau bieu", 404);
        const headers = new Headers();
        obj.writeHttpMetadata(headers);
        headers.set("Cache-Control", "no-store");
        headers.set("Access-Control-Allow-Origin", "*");
        headers.set("Content-Disposition", 'attachment; filename="' + String(rec.ten_file || "mau-bieu").replace(/"/g, "") + '"');
        return new Response(obj.body, { headers });
      }
      if (tvMatch && method === "DELETE") {
        if (!isAdminLike) return err("Chi admin moi duoc xoa mau bieu", 403);
        await ensureThuVienTable(env);
        const rec = await env.DB.prepare("SELECT r2_key FROM thu_vien_bieu_mau WHERE id = ?").bind(Number(tvMatch[1])).first();
        if (!rec) return err("Khong tim thay mau bieu", 404);
        if (rec.r2_key && env.ANH) { try { await env.ANH.delete(rec.r2_key); } catch (e) { /* bo qua */ } }
        await env.DB.prepare("DELETE FROM thu_vien_bieu_mau WHERE id = ?").bind(Number(tvMatch[1])).run();
        return json({ ok: true });
      }
      // ---- Bao cao cham soc diem ban (trong muc Bao cao thong ke) ----
      // Chi admin/subadmin/lanh dao don vi duoc xem (diem ban thuong khong duoc,
      // ke ca khi modules NULL) — pham vi: lanh dao chi thay cay don vi cua minh.
      if (path === "/api/care/reports/summary" && method === "GET") {
        if (!isPrivileged && !isLeaderLike) return err("Chi admin/subadmin va Lanh dao don vi moi xem duoc bao cao cham soc", 403);
        if (!hasModule(me, "reports")) return err("Tai khoan khong co quyen xem bao cao", 403);
        await ensureCareTables(env);
        const from = url.searchParams.get("from") || "0000-01-01";
        const to = url.searchParams.get("to") || "9999-12-31";
        if (isLeaderLike && !me.don_vi_id) return json({ ok: true, tong_luot: 0, tong_diem: 0, theo_dot: [], theo_nguoi: [], theo_don_vi: [], theo_diem: [] });
        const prefix = isLeaderLike ? unitSubtreeCTE() + " " : "";
        const scopeSql = isLeaderLike ? " AND p.don_vi_id IN (SELECT id FROM subtree)" : "";
        const runQ = async (sql, extraBinds) => {
          const binds = isLeaderLike ? [me.don_vi_id, ...extraBinds] : extraBinds;
          return (await env.DB.prepare(prefix + sql).bind(...binds).all()).results || [];
        };
        const base = "FROM cham_soc c JOIN nguoi_dung p ON p.id = c.pos_user_id LEFT JOIN dot_cham_soc dt ON dt.id = c.dot_id LEFT JOIN don_vi dv ON dv.id = p.don_vi_id WHERE substr(c.thoi_gian, 1, 10) BETWEEN ? AND ?" + scopeSql;
        const tot = await runQ("SELECT COUNT(*) AS luot, COUNT(DISTINCT c.pos_user_id) AS diem " + base, [from, to]);
        const theoDot = await runQ("SELECT dt.ten_dot AS ten, COUNT(*) AS luot, COUNT(DISTINCT c.pos_user_id) AS diem " + base + " GROUP BY c.dot_id ORDER BY luot DESC", [from, to]);
        const theoNguoi = await runQ("SELECT c.caregiver_ten AS ten, COUNT(*) AS luot, COUNT(DISTINCT c.pos_user_id) AS diem " + base + " GROUP BY c.caregiver_id ORDER BY luot DESC", [from, to]);
        const theoDonVi = await runQ("SELECT COALESCE(dv.ten_don_vi, 'Chưa thuộc đơn vị') AS ten, COUNT(*) AS luot, COUNT(DISTINCT c.pos_user_id) AS diem " + base + " GROUP BY p.don_vi_id ORDER BY luot DESC", [from, to]);
        const theoDiem = await runQ("SELECT p.ho_ten AS ten, COUNT(*) AS luot, MAX(c.thoi_gian) AS lan_cuoi " + base + " GROUP BY c.pos_user_id ORDER BY luot DESC LIMIT 200", [from, to]);
        return json({ ok: true, tong_luot: tot[0] ? tot[0].luot : 0, tong_diem: tot[0] ? tot[0].diem : 0, theo_dot: theoDot, theo_nguoi: theoNguoi, theo_don_vi: theoDonVi, theo_diem: theoDiem });
      }
      if (path === "/api/care/reports/duq" && method === "GET") {
        if (!isPrivileged && !isLeaderLike) return err("Chi admin/subadmin va Lanh dao don vi moi xem duoc bao cao cham soc", 403);
        if (!hasModule(me, "reports")) return err("Tai khoan khong co quyen xem bao cao", 403);
        await ensureCareTables(env);
        const from = url.searchParams.get("from") || "0000-01-01";
        const to = url.searchParams.get("to") || "9999-12-31";
        if (isLeaderLike && !me.don_vi_id) return json({ ok: true, tong_luot: 0, tong_diem: 0, by_unit: [], by_leader: [], da_cs: [], chua_cs: [] });
        let scopeUnitIds = null;
        if (isLeaderLike) {
          const urs = (await env.DB.prepare(unitSubtreeCTE() + " SELECT id FROM don_vi WHERE id IN (SELECT id FROM subtree)").bind(me.don_vi_id).all()).results || [];
          scopeUnitIds = urs.map((u) => u.id);
        }
        const inScope = (duid) => scopeUnitIds === null || scopeUnitIds.includes(duid);
        const allUnits = (await env.DB.prepare("SELECT id, ten_don_vi FROM don_vi").all()).results || [];
        const duidToName = {};
        for (const u of allUnits) duidToName[u.id] = u.ten_don_vi;
        const normE = (v) => String(v == null ? "" : v).trim().toUpperCase().replace(/\s+/g, "");
        const posRows = (await env.DB.prepare(
          "SELECT u.id, u.ho_ten, u.ten_nhan_vien, u.ma_kenh, u.so_eload, u.don_vi_id, u.loai_kenh, u.mien_cham_soc, d.ten_don_vi AS don_vi_ten, " +
          "u.leader_id, l.ho_ten AS leader_ho_ten, l.ten_nhan_vien AS leader_ten_nv, ld.ten_don_vi AS leader_don_vi_ten " +
          "FROM nguoi_dung u LEFT JOIN don_vi d ON d.id = u.don_vi_id LEFT JOIN nguoi_dung l ON l.id = u.leader_id LEFT JOIN don_vi ld ON ld.id = l.don_vi_id " +
          "WHERE u.role = 'user' AND u.so_eload IS NOT NULL AND TRIM(u.so_eload) != ''"
        ).all()).results || [];
        const posByEload = {};
        for (const p of posRows) { const e = normE(p.so_eload); if (e && !posByEload[e]) posByEload[e] = p; }
        const isDuq = (p) => normLoaiKenh(p.loai_kenh) === "DUQ";
        const isDbl = (p) => normLoaiKenh(p.loai_kenh) === "DBL";
        const prefix = isLeaderLike ? unitSubtreeCTE() + " " : "";
        const scopeSql = isLeaderLike ? " AND p.don_vi_id IN (SELECT id FROM subtree)" : "";
        const binds0 = isLeaderLike ? [me.don_vi_id] : [];
        const vIn = (await env.DB.prepare(prefix +
          "SELECT c.pos_user_id AS pid, p.don_vi_id AS duid, COUNT(*) AS luot, MAX(c.thoi_gian) AS lan_cuoi FROM cham_soc c JOIN nguoi_dung p ON p.id = c.pos_user_id " +
          "WHERE substr(c.thoi_gian, 1, 10) BETWEEN ? AND ?" + scopeSql + " GROUP BY c.pos_user_id"
        ).bind(...binds0, from, to).all()).results || [];
        const vEver = (await env.DB.prepare(prefix +
          "SELECT c.pos_user_id AS pid, MAX(c.thoi_gian) AS lan_cuoi FROM cham_soc c JOIN nguoi_dung p ON p.id = c.pos_user_id " +
          "WHERE 1=1" + scopeSql + " GROUP BY c.pos_user_id"
        ).bind(...binds0).all()).results || [];
        const visMap = {};
        for (const r of vIn) visMap[r.pid] = { luot: r.luot, lan_cuoi: r.lan_cuoi };
        const everMap = {};
        for (const r of vEver) everMap[r.pid] = r.lan_cuoi;
        let tongLuot = 0;
        const diemSet = new Set();
        for (const r of vIn) { tongLuot += r.luot; diemSet.add(r.pid); }
        const uni = Object.values(posByEload).filter((p) => inScope(p.don_vi_id));
        const unitAgg = {};
        const bump = (duid) => {
          const k = duid == null ? "null" : duid;
          return unitAgg[k] || (unitAgg[k] = { don_vi_id: duid == null ? null : duid, ten: duid == null ? "Chưa thuộc đơn vị" : (duidToName[duid] || ("Đơn vị " + duid)), quy_mo_duq: 0, duq_da_cs: 0, duq_mien_cs: 0, quy_mo_dbl: 0, dbl_da_cs: 0, dbl_mien_cs: 0, luot: 0, diem: new Set() });
        };
        for (const p of uni) {
          const a = bump(p.don_vi_id);
          const vis = !!visMap[p.id];
          if (isDuq(p)) { a.quy_mo_duq++; if (vis || p.mien_cham_soc) a.duq_da_cs++; if (p.mien_cham_soc) a.duq_mien_cs++; }
          if (isDbl(p)) { a.quy_mo_dbl++; if (vis || p.mien_cham_soc) a.dbl_da_cs++; if (p.mien_cham_soc) a.dbl_mien_cs++; }
        }
        for (const r of vIn) { const a = bump(r.duid); a.luot += r.luot; a.diem.add(r.pid); }
        const byUnit = Object.values(unitAgg).map((a) => ({
          don_vi_id: a.don_vi_id, ten: a.ten,
          quy_mo_duq: a.quy_mo_duq, duq_da_cs: a.duq_da_cs, duq_mien_cs: a.duq_mien_cs,
          ty_le_duq: a.quy_mo_duq > 0 ? Math.round(a.duq_da_cs / a.quy_mo_duq * 1000) / 10 : null,
          quy_mo_dbl: a.quy_mo_dbl, dbl_da_cs: a.dbl_da_cs, dbl_mien_cs: a.dbl_mien_cs,
          ty_le_dbl: a.quy_mo_dbl > 0 ? Math.round(a.dbl_da_cs / a.quy_mo_dbl * 1000) / 10 : null,
          luot: a.luot, diem: a.diem.size,
        })).sort((x, y) => (y.ty_le_duq || 0) - (x.ty_le_duq || 0) || String(x.ten).localeCompare(String(y.ten), "vi"));
        const leaderName = (p) => (p.leader_ten_nv || p.leader_ho_ten || "").trim();
        const leaderAgg = {};
        for (const p of uni) {
          if (!isDuq(p)) continue;
          const vis = !!visMap[p.id];
          const k = p.leader_id == null ? "null" : p.leader_id;
          const a = leaderAgg[k] || (leaderAgg[k] = { leader_id: p.leader_id == null ? null : p.leader_id, ten: leaderName(p) || "Chưa gán lãnh đạo", don_vi_ten: p.leader_don_vi_ten || "", quy_mo_duq: 0, duq_da_cs: 0, duq_mien_cs: 0 });
          a.quy_mo_duq++; if (vis || p.mien_cham_soc) a.duq_da_cs++; if (p.mien_cham_soc) a.duq_mien_cs++;
        }
        const byLeader = Object.values(leaderAgg).map((a) => ({ ...a, ty_le_duq: a.quy_mo_duq > 0 ? Math.round(a.duq_da_cs / a.quy_mo_duq * 1000) / 10 : null })).sort((x, y) => (y.ty_le_duq || 0) - (x.ty_le_duq || 0) || String(x.ten).localeCompare(String(y.ten), "vi"));
        const daCs = [], chuaCs = [];
        for (const p of uni) {
          if (!isDuq(p)) continue;
          const v = visMap[p.id];
          const row = { ma_kenh: p.ma_kenh || "", ten: p.ho_ten || "", don_vi_ten: p.don_vi_ten || "", nv_quan_ly: p.ten_nhan_vien || "", lanh_dao: leaderName(p), luot: v ? v.luot : 0, lan_cuoi: v ? v.lan_cuoi : (everMap[p.id] || null), mien_cs: !!p.mien_cham_soc };
          if (v || p.mien_cham_soc) daCs.push(row); else chuaCs.push(row);
        }
        daCs.sort((a, b) => (b.luot - a.luot) || String(a.ten).localeCompare(String(b.ten), "vi"));
        chuaCs.sort((a, b) => String(a.ten).localeCompare(String(b.ten), "vi"));
        return json({ ok: true, tong_luot: tongLuot, tong_diem: diemSet.size, by_unit: byUnit, by_leader: byLeader, da_cs: daCs, chua_cs: chuaCs });
      }
      if (path === "/api/care/reports/nvkd" && method === "GET") {
        if (!isPrivileged && !isLeaderLike) return err("Chi admin/subadmin va Lanh dao don vi moi xem duoc bao cao cham soc", 403);
        if (!hasModule(me, "reports")) return err("Tai khoan khong co quyen xem bao cao", 403);
        let thang = String(url.searchParams.get("thang") || "").trim();
        if (!/^\d{4}-\d{2}$/.test(thang)) thang = saigonNow().slice(0, 7);
        if (isLeaderLike && !me.don_vi_id) return json({ ok: true, thang, has_data: false, tables: [], by_unit: [], by_nv: [], tong: { sl_duq: 0, sl_duq_cs: 0, ty_le_duq: null, sl_dbl: 0, sl_dbl_cs: 0, ty_le_dbl: null }, da_cs: [], chua_cs: [] });
        let scopeUnitIds = null;
        if (isLeaderLike) {
          const urs = (await env.DB.prepare(unitSubtreeCTE() + " SELECT id FROM don_vi WHERE id IN (SELECT id FROM subtree)").bind(me.don_vi_id).all()).results || [];
          scopeUnitIds = urs.map((u) => u.id);
        }
        const r = await buildCareNvkd(env, [thang], scopeUnitIds);
        const mgrName = new Map((r.by_nv || []).map((nv) => [nv.ma_nv, nv.ten_nv]));
        const daCs = [], chuaCs = [];
        for (const p of r.posMap.values()) {
          if (p.type !== "DUQ" && p.type !== "DBL") continue;
          if (scopeUnitIds !== null && !(p.don_vi_id != null && scopeUnitIds.includes(p.don_vi_id))) continue;
          const days = p.days[thang] || new Set();
          const dayArr = [...days].sort();
          const cared = p.type === "DUQ" ? days.size >= 2 : days.size >= 1;
          const row = { ma_kenh: p.code || "", ten: p.ten || "", don_vi_ten: p.ten_don_vi || "", loai: p.type, nv_quan_ly: mgrName.get(p.mgr) || p.mgrTen || p.mgr || "", so_ngay: days.size, lan_cuoi: dayArr.length ? dayArr[dayArr.length - 1] : null };
          if (cared) daCs.push(row); else chuaCs.push(row);
        }
        daCs.sort((a, b) => (b.so_ngay - a.so_ngay) || String(a.ten).localeCompare(String(b.ten), "vi"));
        chuaCs.sort((a, b) => String(a.ten).localeCompare(String(b.ten), "vi"));
        return json({ ok: true, thang, has_data: r.tables.length > 0, tables: r.tables, by_unit: r.by_unit, by_nv: r.by_nv, tong: r.tong, da_cs: daCs, chua_cs: chuaCs });
      }
      if (path === "/api/care/reports/detail" && method === "GET") {
        if (!isPrivileged && !isLeaderLike) return err("Chi admin/subadmin va Lanh dao don vi moi xem duoc bao cao cham soc", 403);
        if (!hasModule(me, "reports")) return err("Tai khoan khong co quyen xem bao cao", 403);
        await ensureCareTables(env);
        const from = url.searchParams.get("from") || "0000-01-01";
        const to = url.searchParams.get("to") || "9999-12-31";
        const limit = Math.min(1000, Number(url.searchParams.get("limit")) || 1000);
        if (isLeaderLike && !me.don_vi_id) return json({ ok: true, records: [] });
        const base = "SELECT c.id, c.thoi_gian, dt.ten_dot, p.ho_ten AS pos_ten, d.ten_don_vi AS don_vi_ten, c.caregiver_ten, c.khoang_cach_m, c.ghi_chu, c.y_kien FROM cham_soc c JOIN nguoi_dung p ON p.id = c.pos_user_id LEFT JOIN don_vi d ON d.id = p.don_vi_id LEFT JOIN dot_cham_soc dt ON dt.id = c.dot_id WHERE substr(c.thoi_gian, 1, 10) BETWEEN ? AND ?";
        let sql = base;
        let binds = [from, to];
        if (isLeaderLike) {
          sql = unitSubtreeCTE() + " " + base + " AND p.don_vi_id IN (SELECT id FROM subtree)";
          binds = [me.don_vi_id, from, to];
        }
        sql += " ORDER BY c.thoi_gian DESC LIMIT ?";
        binds.push(limit);
        const res = await env.DB.prepare(sql).bind(...binds).all();
        return json({ ok: true, records: res.results || [] });
      }

      // ---- Cai dat tai khoan ----
      if (path === "/api/settings/password" && method === "POST") {
        const b = await readBody(request);
        const full = await env.DB.prepare("SELECT * FROM nguoi_dung WHERE id = ?").bind(me.id).first();
        const oldHash = await hashPassword(String(b.old_password || ""), full.salt);
        if (oldHash !== full.password_hash) return err("Mat khau cu khong dung", 422);
        if (!b.new_password || String(b.new_password).length < 8) return err("Mat khau moi phai co it nhat 8 ky tu", 422);
        const salt = randomSalt();
        const hash = await hashPassword(String(b.new_password), salt);
        await env.DB.prepare("UPDATE nguoi_dung SET password_hash = ?, salt = ? WHERE id = ?")
          .bind(hash, salt, me.id)
          .run();
        return json({ ok: true });
      }
      if (path === "/api/settings/contact" && method === "POST") {
        const b = await readBody(request);
        await env.DB.prepare("UPDATE nguoi_dung SET so_eload = ?, so_vi = ? WHERE id = ?")
          .bind(toText(b.so_eload), toText(b.so_vi), me.id)
          .run();
        return json({ ok: true });
      }

      return err("Khong tim thay chuc nang: " + path, 404);
    } catch (e) {
      return err("Loi he thong: " + (e && e.message ? e.message : String(e)), 500);
    }
  },
};

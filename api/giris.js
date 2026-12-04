const crypto = require("crypto");

function createToken(rol) {
  const secret = process.env.AUTH_SECRET || process.env.ADMIN_SIFRE || process.env.ADMIN_PASSWORD || "optibox-secret";
  const payload = Buffer.from(
    JSON.stringify({ rol, exp: Date.now() + 1000 * 60 * 60 * 12 })
  ).toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, mesaj: "Sadece POST desteklenir." });
  }

  const { rol, sifre } = req.body || {};
  const adminPass = process.env.ADMIN_SIFRE || process.env.ADMIN_PASSWORD;
  const editorPass = process.env.EDITOR_SIFRE || process.env.EDITOR_PASSWORD;

  if (!adminPass || !editorPass) {
    return res.status(500).json({ ok: false, mesaj: "Sunucu şifre değişkenleri (ADMIN_SIFRE / EDITOR_SIFRE) eksik." });
  }

  if (rol === "admin" && sifre === adminPass) {
    return res.status(200).json({ ok: true, rol: "admin", token: createToken("admin") });
  }

  if (rol === "editor" && sifre === editorPass) {
    return res.status(200).json({ ok: true, rol: "editor", token: createToken("editor") });
  }

  return res.status(401).json({ ok: false, mesaj: "Hatalı şifre! Seçtiğiniz rolü ve şifreyi kontrol edin." });
};

const crypto = require("crypto");

function verifyToken(authHeader) {
  if (!authHeader || !authHeader.startsWith("Bearer ")) return null;
  const token = authHeader.slice(7);
  const parts = token.split(".");
  if (parts.length !== 2) return null;

  const secret = process.env.AUTH_SECRET || process.env.ADMIN_SIFRE || process.env.ADMIN_PASSWORD || "optibox-secret";
  const expectedSig = crypto.createHmac("sha256", secret).update(parts[0]).digest("base64url");
  if (parts[1] !== expectedSig) return null;

  try {
    const payload = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    if (!payload.exp || Date.now() > payload.exp) return null;
    return payload.rol;
  } catch {
    return null;
  }
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, mesaj: "Sadece POST desteklenir." });
  }

  const rol = verifyToken(req.headers.authorization);
  if (!rol) {
    return res.status(401).json({ ok: false, mesaj: "Görsel yüklemek için giriş yapmalısınız." });
  }

  try {
    const { put } = await import("@vercel/blob");
    const { dosyaAdi, dataUrl } = req.body || {};

    if (!dataUrl || typeof dataUrl !== "string" || !dataUrl.startsWith("data:image/")) {
      return res.status(400).json({ ok: false, mesaj: "Geçerli bir görsel verisi gönderilmedi." });
    }

    const match = dataUrl.match(/^data:(image\/[a-zA-Z0-9.+-]+);base64,(.+)$/);
    if (!match) {
      return res.status(400).json({ ok: false, mesaj: "Görsel formatı okunamadı." });
    }

    const contentType = match[1];
    const buffer = Buffer.from(match[2], "base64");
    const safeName = (dosyaAdi || "gorsel.jpg").replace(/[^a-zA-Z0-9._-]/g, "_");
    const blobPath = `optibox-medya/${Date.now()}-${safeName}`;

    const blob = await put(blobPath, buffer, {
      access: "public",
      contentType
    });

    return res.status(200).json({ ok: true, url: blob.url });
  } catch (err) {
    return res.status(500).json({ ok: false, mesaj: "Görsel yüklenemedi: " + (err.message || "Bilinmeyen hata") });
  }
};

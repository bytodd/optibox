const crypto = require("crypto");

const DATA_FILENAME = "optibox-veri.json";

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

async function readCurrentBlobData() {
  const { list } = await import("@vercel/blob");
  const { blobs } = await list({ prefix: DATA_FILENAME });
  const target = blobs.find((b) => b.pathname === DATA_FILENAME) || blobs[0];
  if (!target) return null;
  const resp = await fetch(`${target.url}?t=${Date.now()}`, { cache: "no-store" });
  if (!resp.ok) return null;
  return await resp.json();
}

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store, max-age=0");

  if (req.method === "GET") {
    try {
      const data = await readCurrentBlobData();
      if (!data) return res.status(200).json({ empty: true });
      return res.status(200).json({ empty: false, data });
    } catch (err) {
      return res.status(500).json({ ok: false, mesaj: "Veri okunamadı: " + (err.message || "") });
    }
  }

  if (req.method === "POST") {
    const rol = verifyToken(req.headers.authorization);
    if (!rol) {
      return res.status(401).json({ ok: false, mesaj: "Oturumunuz geçersiz veya süresi dolmuş. Lütfen tekrar giriş yapın." });
    }

    try {
      const { put } = await import("@vercel/blob");
      const incoming = req.body;
      if (!incoming || typeof incoming !== "object") {
        return res.status(400).json({ ok: false, mesaj: "Geçersiz veri formatı." });
      }

      let dataToSave = incoming;

      if (rol === "editor") {
        const existing = (await readCurrentBlobData()) || {};
        dataToSave = {
          ...existing,
          urunler: Array.isArray(incoming.urunler) ? incoming.urunler : (existing.urunler || [])
        };
      }

      await put(DATA_FILENAME, JSON.stringify(dataToSave, null, 2), {
        access: "public",
        addRandomSuffix: false,
        allowOverwrite: true,
        contentType: "application/json; charset=utf-8"
      });

      return res.status(200).json({ ok: true, rol, mesaj: "Değişiklikler canlıya kaydedildi." });
    } catch (err) {
      return res.status(500).json({ ok: false, mesaj: "Kayıt sırasında hata oluştu: " + (err.message || "") });
    }
  }

  return res.status(405).json({ ok: false, mesaj: "Desteklenmeyen istek." });
};

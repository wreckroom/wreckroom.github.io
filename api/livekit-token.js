const admin = require("firebase-admin");
const { AccessToken } = require("livekit-server-sdk");

const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || "https://wreckroom.github.io";

function setCors(req, res) {
  const origin = req.headers.origin;
  if (origin === ALLOWED_ORIGIN) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
  }
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
  res.setHeader("Access-Control-Max-Age", "86400");
}

function getFirebaseAdmin() {
  if (!admin.apps.length) {
    const privateKey = (process.env.FIREBASE_PRIVATE_KEY || "").replace(/\\n/g, "\n");
    if (!process.env.FIREBASE_PROJECT_ID || !process.env.FIREBASE_CLIENT_EMAIL || !privateKey) {
      throw new Error("Firebase server credentials are not configured.");
    }
    admin.initializeApp({
      credential: admin.credential.cert({
        projectId: process.env.FIREBASE_PROJECT_ID,
        clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
        privateKey
      })
    });
  }
  return admin;
}

module.exports = async function handler(req, res) {
  setCors(req, res);
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed." });
  if (req.headers.origin && req.headers.origin !== ALLOWED_ORIGIN) {
    return res.status(403).json({ error: "Origin not allowed." });
  }

  try {
    const authorization = req.headers.authorization || "";
    const match = authorization.match(/^Bearer (.+)$/i);
    if (!match) return res.status(401).json({ error: "Sign in is required." });

    const firebase = getFirebaseAdmin();
    const decoded = await firebase.auth().verifyIdToken(match[1]);
    const uid = decoded.uid;
    if (!uid) return res.status(401).json({ error: "Invalid account." });

    const apiKey = process.env.LIVEKIT_API_KEY;
    const apiSecret = process.env.LIVEKIT_API_SECRET;
    if (!apiKey || !apiSecret || !process.env.LIVEKIT_URL) {
      return res.status(500).json({ error: "Voice chat is not configured yet." });
    }

    const requestedName = typeof req.body?.name === "string" ? req.body.name.trim() : "";
    const displayName = (requestedName || decoded.name || decoded.email || "Wreckroom member")
      .replace(/[<>\\u0000-\\u001f]/g, "")
      .slice(0, 30) || "Wreckroom member";

    const token = new AccessToken(apiKey, apiSecret, {
      identity: uid,
      name: displayName,
      ttl: "2h"
    });
    token.addGrant({
      roomJoin: true,
      room: "wreckroom-community",
      canPublish: true,
      canSubscribe: true,
      canPublishData: true
    });

    const jwt = await token.toJwt();
    return res.status(200).json({ token: jwt, url: process.env.LIVEKIT_URL, room: "wreckroom-community" });
  } catch (error) {
    console.error("LiveKit token error:", error.message);
    return res.status(401).json({ error: "Could not authorize voice chat." });
  }
};

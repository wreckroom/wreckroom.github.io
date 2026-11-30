const admin = require("firebase-admin");

const ALLOWED_ORIGINS = new Set([
  process.env.ALLOWED_ORIGIN,
  "https://wreckroomgithubio.vercel.app",
  "https://wreckroom.github.io"
].filter(Boolean));

function setCors(req, res) {
  const origin = req.headers.origin;
  if (ALLOWED_ORIGINS.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
  }
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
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
      }),
      databaseURL: process.env.FIREBASE_DATABASE_URL ||
        "https://chatromm-88269-default-rtdb.europe-west1.firebasedatabase.app"
    });
  }
  return admin;
}

function validUid(value) {
  return typeof value === "string" && value.length > 0 && value.length <= 128 &&
    /^[A-Za-z0-9_-]+$/.test(value);
}

async function listAllUsers(auth) {
  const users = [];
  let pageToken;
  do {
    const page = await auth.listUsers(1000, pageToken);
    users.push(...page.users);
    pageToken = page.pageToken;
  } while (pageToken);
  users.sort((a, b) => {
    const timeDifference = Date.parse(a.metadata.creationTime) - Date.parse(b.metadata.creationTime);
    return timeDifference || a.uid.localeCompare(b.uid);
  });
  return users;
}

async function allocateNumber(database, targetUid) {
  const numbersRef = database.ref("userNumbers");
  const result = await numbersRef.transaction(current => {
    const numbers = current && typeof current === "object" ? { ...current } : {};
    if (Number.isSafeInteger(numbers[targetUid]) && numbers[targetUid] > 0) return numbers;
    let highest = 0;
    for (const value of Object.values(numbers)) {
      if (Number.isSafeInteger(value) && value > highest) highest = value;
    }
    numbers[targetUid] = highest + 1;
    return numbers;
  }, undefined, false);
  return result.snapshot.child(targetUid).val();
}

async function initializeNumbers(firebase) {
  const database = firebase.database();
  const initializedRef = database.ref("userNumbersMeta/initialized");
  const initialized = await initializedRef.get();
  if (initialized.val() === true) return;

  const users = await listAllUsers(firebase.auth());
  const numbersRef = database.ref("userNumbers");
  await numbersRef.transaction(current => {
    const numbers = current && typeof current === "object" ? { ...current } : {};
    let highest = 0;
    for (const value of Object.values(numbers)) {
      if (Number.isSafeInteger(value) && value > highest) highest = value;
    }
    for (const user of users) {
      if (!Number.isSafeInteger(numbers[user.uid]) || numbers[user.uid] < 1) {
        numbers[user.uid] = ++highest;
      }
    }
    return numbers;
  }, undefined, false);
  await initializedRef.set(true);
}

module.exports = async function handler(req, res) {
  setCors(req, res);
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.headers.origin && !ALLOWED_ORIGINS.has(req.headers.origin)) {
    return res.status(403).json({ error: "Origin not allowed." });
  }

  try {
    const firebase = getFirebaseAdmin();
    const database = firebase.database();

    if (req.method === "GET") {
      const targetUid = req.query?.uid;
      if (!validUid(targetUid)) return res.status(400).json({ error: "A valid uid is required." });
      // Ensure existing accounts receive their permanent number even when
      // their public profile is opened before they visit the chatroom.
      await initializeNumbers(firebase);
      let snapshot = await database.ref("userNumbers/" + targetUid).get();
      if (!snapshot.exists()) {
        // Never allocate numbers for arbitrary/nonexistent UIDs.
        await firebase.auth().getUser(targetUid);
        await allocateNumber(database, targetUid);
        snapshot = await database.ref("userNumbers/" + targetUid).get();
      }
      if (!snapshot.exists()) return res.status(404).json({ error: "UID number not assigned yet." });
      return res.status(200).json({ number: snapshot.val() });
    }

    if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed." });

    const authorization = req.headers.authorization || "";
    const match = authorization.match(/^Bearer (.+)$/i);
    if (!match) return res.status(401).json({ error: "Sign in is required." });

    const decoded = await firebase.auth().verifyIdToken(match[1]);
    if (!decoded.uid) return res.status(401).json({ error: "Invalid account." });

    await initializeNumbers(firebase);
    const number = await allocateNumber(database, decoded.uid);
    return res.status(200).json({ number });
  } catch (error) {
    console.error("UID number error:", error.message);
    return res.status(500).json({ error: "Could not load the UID number." });
  }
};

require("dotenv").config();

const express = require("express");
const http = require("http");
const https = require("https");
const crypto = require("crypto");
const cors = require("cors");
const mongoose = require("mongoose");
const { Server } = require("socket.io");

const connectDB = require("./config/database");
const { uploadImage } = require("./config/cloudinary");
const User = require("./models/User");
const Conversation = require("./models/Conversation");
const Message = require("./models/Message");

const isProduction = (process.env.NODE_ENV || "").trim() === "production";
const clientOrigin = process.env.CLIENT_ORIGIN || "http://localhost:5173";

// Environment Validation (Fail Fast in Production)
if (isProduction) {
  const missing = [];
  if (!process.env.MONGODB_URI) missing.push("MONGODB_URI");
  if (!process.env.CLOUDINARY_CLOUD_NAME) missing.push("CLOUDINARY_CLOUD_NAME");
  if (!process.env.CLOUDINARY_API_KEY) missing.push("CLOUDINARY_API_KEY");
  if (!process.env.CLOUDINARY_API_SECRET) missing.push("CLOUDINARY_API_SECRET");
  if (!process.env.CLIENT_ORIGIN) missing.push("CLIENT_ORIGIN");

  if (missing.length > 0) {
    console.error(`FATAL CONFIG ERROR: Missing required production environment variables: ${missing.join(", ")}`);
    process.exit(1);
  }

  if (
    process.env.MONGODB_URI.includes("127.0.0.1") ||
    process.env.MONGODB_URI.includes("localhost")
  ) {
    console.error("FATAL CONFIG ERROR: Localhost MONGODB_URI is not allowed in production!");
    process.exit(1);
  }
}

const app = express();
app.use(cors({ origin: clientOrigin, credentials: true }));
app.use(express.json());

// Health Check Endpoint
app.get("/health", (req, res) => {
  const isDbConnected = mongoose.connection.readyState === 1;
  res.status(isDbConnected ? 200 : 503).json({
    status: "ok",
    database: isDbConnected ? "connected" : "disconnected",
  });
});

const httpServer = http.createServer(app);
const io = new Server(httpServer, {
  cors: {
    origin: clientOrigin,
    credentials: true,
  },
});

// In-memory runtime stores (presence & rate-limiting only — MongoDB is source of truth)
const onlineUsers = new Map(); // socketId => { socketId, uid, username, status, customStatus, joinedAt }
const rateLimits = new Map(); // uid => Map(eventType => number[])

// --- Firebase Token Verification ---
let googleCertsCache = null;
let googleCertsExpiry = 0;

function fetchGoogleCertificates() {
  return new Promise((resolve, reject) => {
    if (googleCertsCache && Date.now() < googleCertsExpiry) {
      return resolve(googleCertsCache);
    }
    https
      .get(
        "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com",
        (res) => {
          let data = "";
          res.on("data", (chunk) => (data += chunk));
          res.on("end", () => {
            try {
              const certs = JSON.parse(data);
              const cacheControl = res.headers["cache-control"];
              let maxAge = 3600;
              if (cacheControl) {
                const match = cacheControl.match(/max-age=(\d+)/);
                if (match) maxAge = parseInt(match[1], 10);
              }
              googleCertsCache = certs;
              googleCertsExpiry = Date.now() + maxAge * 1000;
              resolve(certs);
            } catch (err) {
              reject(err);
            }
          });
        }
      )
      .on("error", (err) => reject(err));
  });
}

async function verifyFirebaseToken(token) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;

  try {
    const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));

    const nowSec = Math.floor(Date.now() / 1000);
    if (payload.exp && payload.exp < nowSec) return null;
    if (payload.iat && payload.iat > nowSec + 300) return null;

    const expectedProjectId = "auth-0903-a30b6";
    if (payload.aud !== expectedProjectId) return null;
    if (payload.iss !== `https://securetoken.google.com/${expectedProjectId}`) return null;
    if (!payload.sub || typeof payload.sub !== "string") return null;

    const certs = await fetchGoogleCertificates();
    const cert = certs[header.kid];
    if (!cert) return null;

    const verifier = crypto.createVerify("RSA-SHA256");
    verifier.update(`${parts[0]}.${parts[1]}`);
    const signature = Buffer.from(parts[2], "base64url");

    const isValid = verifier.verify(cert, signature);
    if (!isValid) return null;

    const username =
      payload.name || payload.email?.split("@")[0] || payload.sub.slice(0, 8);
    return {
      uid: payload.sub,
      email: payload.email || "",
      username,
    };
  } catch (e) {
    return null;
  }
}

// Socket.IO Middleware for Server-Authoritative Identity
io.use(async (socket, next) => {
  try {
    const token = socket.handshake.auth?.token;
    if (!token) {
      return next(new Error("Authentication token required"));
    }

    let user = await verifyFirebaseToken(token);

    // Mock token support ONLY when NODE_ENV === "test"
    const isTestEnv = (process.env.NODE_ENV || "").trim() === "test";
    if (
      isTestEnv &&
      !user &&
      typeof token === "string" &&
      token.startsWith("mock-token:")
    ) {
      const parts = token.split(":");
      if (parts.length >= 3) {
        user = {
          uid: parts[1],
          username: parts[2],
          email: `${parts[2]}@test.com`,
        };
      }
    }

    if (!user) {
      return next(new Error("Authentication failed"));
    }

    socket.user = user;

    // Upsert user into MongoDB
    try {
      await User.findOneAndUpdate(
        { uid: user.uid },
        { username: user.username, email: user.email, lastSeen: new Date() },
        { upsert: true, new: true }
      );
    } catch (dbErr) {
      console.error("User upsert failed:", dbErr.message);
    }

    next();
  } catch (err) {
    next(new Error("Authentication error"));
  }
});

// --- UID-Based Rate Limiting Helper ---
function checkRateLimit(userUid, eventType, maxAllowed, windowMs) {
  if (!userUid || typeof userUid !== "string") return false;
  const now = Date.now();
  if (!rateLimits.has(userUid)) {
    rateLimits.set(userUid, new Map());
  }
  const userEvents = rateLimits.get(userUid);
  if (!userEvents.has(eventType)) {
    userEvents.set(eventType, []);
  }

  let timestamps = userEvents.get(eventType);
  timestamps = timestamps.filter((ts) => now - ts < windowMs);

  if (timestamps.length >= maxAllowed) {
    return false;
  }

  timestamps.push(now);
  userEvents.set(eventType, timestamps);
  return true;
}

// --- Helper Functions ---
function getDMConversationId(uid1, uid2) {
  const sorted = [uid1 || "anon1", uid2 || "anon2"].sort();
  return `dm_${sorted[0]}_${sorted[1]}`;
}

async function isAuthorizedForConversationAsync(socket, conversationId) {
  if (!conversationId || typeof conversationId !== "string") return false;
  if (conversationId === "global-chat") return true;

  if (conversationId.startsWith("dm_")) {
    const parts = conversationId.split("_");
    if (parts.length !== 3) return false;
    const uid1 = parts[1];
    const uid2 = parts[2];
    const userUid = socket.user?.uid;
    if (userUid !== uid1 && userUid !== uid2) return false;

    // Database Membership Authority Check
    try {
      const conv = await Conversation.findOne({ conversationId }).lean();
      if (conv) {
        if (conv.type !== "dm") return false;
        return Array.isArray(conv.participants) && conv.participants.includes(userUid);
      }
    } catch (err) {
      console.error("Database auth check failed:", err.message);
      return false;
    }
    return true; // New conversation not yet saved in DB, passed string check
  }

  return false;
}

function validateTextMessage(text) {
  if (typeof text !== "string") return null;
  const trimmed = text.trim();
  if (trimmed.length === 0 || trimmed.length > 5000) return null;
  return trimmed;
}

function validateImagePayload(image) {
  if (!image) return null;
  if (typeof image !== "string") return null;
  if (image.length > 7000000) return null; // 7MB limit

  const dataUrlRegex = /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i;
  const httpUrlRegex = /^https?:\/\/.+\.(png|jpg|jpeg|webp|gif)(\?.*)?$/i;

  if (dataUrlRegex.test(image) || httpUrlRegex.test(image)) {
    return image;
  }
  return null;
}

function getSocketsByUid(uid) {
  const sockets = [];
  if (!uid) return sockets;
  for (const [socketId, userObj] of onlineUsers.entries()) {
    if (userObj.uid === uid) {
      const s = io.sockets.sockets.get(socketId);
      if (s) sockets.push(s);
    }
  }
  return sockets;
}

function getUniqueOnlineUsers() {
  const uniqueMap = new Map();
  for (const userObj of onlineUsers.values()) {
    if (userObj.uid) {
      uniqueMap.set(userObj.uid, {
        socketId: userObj.socketId,
        uid: userObj.uid,
        username: userObj.username,
        status: userObj.status || "online",
        customStatus: userObj.customStatus || "",
        joinedAt: userObj.joinedAt,
      });
    }
  }
  return Array.from(uniqueMap.values());
}

function formatMessageForClient(msg) {
  return {
    id: msg.id,
    conversationId: msg.conversationId,
    uid: msg.uid,
    sender: msg.sender,
    text: msg.text || "",
    image: msg.image || null,
    timestamp: msg.timestamp,
    reactions: msg.reactions || {},
  };
}

io.on("connection", (socket) => {
  console.log(`Socket connected: ${socket.id} (user: ${socket.user.username})`);

  socket.join("global-chat");

  // --- join-room ---
  socket.on("join-room", async (data) => {
    try {
      const userObj = {
        socketId: socket.id,
        username: socket.user.username,
        uid: socket.user.uid,
        status: data?.status || "online",
        customStatus: data?.customStatus || "",
        joinedAt: new Date().toISOString(),
      };
      onlineUsers.set(socket.id, userObj);

      // Load user's conversations from MongoDB
      let userConvs = [];
      try {
        const dbConvs = await Conversation.find({
          participants: socket.user.uid,
        }).lean();

        for (const conv of dbConvs) {
          socket.join(conv.conversationId);

          const otherUid = conv.participants.find((p) => p !== socket.user.uid);
          let recipientUsername = "User";
          if (otherUid) {
            try {
              const recipientUser = await User.findOne({ uid: otherUid }).lean();
              if (recipientUser) recipientUsername = recipientUser.username;
            } catch (e) {}
          }

          userConvs.push({
            id: conv.conversationId,
            type: "direct",
            name: recipientUsername,
            recipientUid: otherUid || "",
            recipientUsername,
          });
        }
      } catch (dbErr) {
        console.error("Failed to load user conversations:", dbErr.message);
      }

      if (userConvs.length > 0) {
        socket.emit("user-conversations", userConvs);
      }

      // Load global-chat history from MongoDB
      let history = [];
      try {
        const dbMessages = await Message.find({ conversationId: "global-chat" })
          .sort({ timestamp: -1 })
          .limit(50)
          .lean();
        history = dbMessages.reverse().map(formatMessageForClient);
      } catch (dbErr) {
        console.error("Failed to load global-chat history:", dbErr.message);
      }

      socket.emit("previous-messages", {
        conversationId: "global-chat",
        messages: history,
      });

      io.emit("online-users", getUniqueOnlineUsers());
    } catch (err) {
      console.error("Error in join-room handler:", err.message);
    }
  });

  // --- join-conversation ---
  socket.on("join-conversation", async (data) => {
    try {
      const conversationId = data?.conversationId || "global-chat";
      const isAuthz = await isAuthorizedForConversationAsync(socket, conversationId);
      if (!isAuthz) {
        console.warn(`Unauthorized join-conversation attempt by ${socket.user.uid} for ${conversationId}`);
        return;
      }

      socket.join(conversationId);

      // Load message history from MongoDB
      let history = [];
      try {
        const dbMessages = await Message.find({ conversationId })
          .sort({ timestamp: -1 })
          .limit(50)
          .lean();
        history = dbMessages.reverse().map(formatMessageForClient);
      } catch (dbErr) {
        console.error("Failed to load message history:", dbErr.message);
      }

      socket.emit("previous-messages", {
        conversationId,
        messages: history,
      });
    } catch (err) {
      console.error("Error in join-conversation handler:", err.message);
    }
  });

  // --- start-dm ---
  socket.on("start-dm", async (data) => {
    try {
      if (!checkRateLimit(socket.user.uid, "start-dm", 5, 5000)) {
        console.warn(`Rate limit exceeded for start-dm by ${socket.user.uid}`);
        return;
      }

      const targetUid = data?.targetUid;
      if (!targetUid || typeof targetUid !== "string" || targetUid === socket.user.uid) return;

      const currentUid = socket.user.uid;
      const currentUsername = socket.user.username;

      // Database Target User Authority: Target user MUST exist in MongoDB
      let targetUser = null;
      try {
        targetUser = await User.findOne({ uid: targetUid }).lean();
      } catch (dbErr) {
        console.error("Target user lookup failed:", dbErr.message);
      }

      if (!targetUser) {
        console.warn(`Rejecting start-dm: target user ${targetUid} does not exist in MongoDB`);
        socket.emit("dm-error", { error: "Target user does not exist" });
        return;
      }

      // Authoritative target username from MongoDB User document
      const targetUsername = targetUser.username;
      const conversationId = getDMConversationId(currentUid, targetUid);

      // Persist conversation to MongoDB
      try {
        await Conversation.findOneAndUpdate(
          { conversationId },
          {
            conversationId,
            type: "dm",
            participants: [currentUid, targetUid].sort(),
          },
          { upsert: true, new: true }
        );
      } catch (dbErr) {
        console.error("Conversation save failed:", dbErr.message);
        socket.emit("dm-error", { error: "Failed to create conversation" });
        return;
      }

      const dmObjForSender = {
        id: conversationId,
        type: "direct",
        name: targetUsername,
        recipientUid: targetUid,
        recipientUsername: targetUsername,
      };

      const dmObjForTarget = {
        id: conversationId,
        type: "direct",
        name: currentUsername,
        recipientUid: currentUid,
        recipientUsername: currentUsername,
      };

      // Join sockets to DM room
      const senderSockets = getSocketsByUid(currentUid);
      senderSockets.forEach((s) => s.join(conversationId));

      const targetSockets = getSocketsByUid(targetUid);
      if (targetSockets.length > 0) {
        targetSockets.forEach((s) => s.join(conversationId));
      }

      // Load existing DM history from MongoDB
      let history = [];
      try {
        const dbMessages = await Message.find({ conversationId })
          .sort({ timestamp: -1 })
          .limit(50)
          .lean();
        history = dbMessages.reverse().map(formatMessageForClient);
      } catch (dbErr) {
        console.error("Failed to load DM history:", dbErr.message);
      }

      senderSockets.forEach((s) => {
        s.emit("dm-started", {
          conversation: dmObjForSender,
          messages: history,
        });
      });

      if (targetSockets.length > 0) {
        targetSockets.forEach((s) => {
          s.emit("dm-started", {
            conversation: dmObjForTarget,
            messages: history,
          });
        });
      }
    } catch (err) {
      console.error("Error in start-dm handler:", err.message);
    }
  });

  // --- update-status ---
  socket.on("update-status", (data) => {
    try {
      const user = onlineUsers.get(socket.id);
      if (user) {
        if (data?.status) user.status = data.status;
        if (data?.customStatus !== undefined) user.customStatus = data.customStatus;
        onlineUsers.set(socket.id, user);
        io.emit("online-users", getUniqueOnlineUsers());
      }
    } catch (err) {
      console.error("Error in update-status handler:", err.message);
    }
  });

  // --- typing-start & typing-stop ---
  socket.on("typing-start", async (data) => {
    try {
      const conversationId = data?.conversationId || "global-chat";
      const isAuthz = await isAuthorizedForConversationAsync(socket, conversationId);
      if (!isAuthz) return;

      socket.to(conversationId).emit("user-typing-start", {
        conversationId,
        username: socket.user.username,
        socketId: socket.id,
      });
    } catch (err) {
      console.error("Error in typing-start handler:", err.message);
    }
  });

  socket.on("typing-stop", async (data) => {
    try {
      const conversationId = data?.conversationId || "global-chat";
      const isAuthz = await isAuthorizedForConversationAsync(socket, conversationId);
      if (!isAuthz) return;

      socket.to(conversationId).emit("user-typing-stop", {
        conversationId,
        username: socket.user.username,
        socketId: socket.id,
      });
    } catch (err) {
      console.error("Error in typing-stop handler:", err.message);
    }
  });

  // --- add-reaction ---
  socket.on("add-reaction", async (data) => {
    try {
      if (!checkRateLimit(socket.user.uid, "add-reaction", 10, 3000)) {
        console.warn(`Rate limit exceeded for add-reaction by ${socket.user.uid}`);
        return;
      }

      const { messageId, emoji, conversationId } = data || {};
      if (!messageId || !emoji || typeof emoji !== "string" || emoji.length > 8) return;

      const convId = conversationId || "global-chat";
      const isAuthz = await isAuthorizedForConversationAsync(socket, convId);
      if (!isAuthz) return;

      // Load message from MongoDB and update reaction
      try {
        const msg = await Message.findOne({ id: messageId, conversationId: convId });
        if (!msg) return;

        if (!msg.reactions) msg.reactions = {};
        if (!msg.reactions[emoji]) msg.reactions[emoji] = [];

        const userUid = socket.user.uid;
        const userIndex = msg.reactions[emoji].indexOf(userUid);
        if (userIndex > -1) {
          msg.reactions[emoji].splice(userIndex, 1);
          if (msg.reactions[emoji].length === 0) delete msg.reactions[emoji];
        } else {
          msg.reactions[emoji].push(userUid);
        }

        msg.markModified("reactions");
        await msg.save();

        const updatePayload = {
          messageId,
          conversationId: convId,
          reactions: msg.reactions,
        };

        if (convId === "global-chat") {
          io.emit("reaction-updated", updatePayload);
        } else {
          io.to(convId).emit("reaction-updated", updatePayload);
        }
      } catch (dbErr) {
        console.error("Reaction update failed:", dbErr.message);
      }
    } catch (err) {
      console.error("Error in add-reaction handler:", err.message);
    }
  });

  // --- send-message ---
  socket.on("send-message", async (msgData) => {
    try {
      if (!checkRateLimit(socket.user.uid, "send-message", 10, 3000)) {
        console.warn(`Rate limit exceeded for send-message by ${socket.user.uid}`);
        return;
      }

      if (!msgData || typeof msgData !== "object") return;
      const conversationId = msgData.conversationId || "global-chat";

      const isAuthz = await isAuthorizedForConversationAsync(socket, conversationId);
      if (!isAuthz) {
        console.warn(`Unauthorized send-message attempt by ${socket.user.uid} for ${conversationId}`);
        socket.emit("message-error", { error: "Unauthorized for conversation" });
        return;
      }

      const text = validateTextMessage(msgData.text);
      const validatedImage = validateImagePayload(msgData.image);

      if (msgData.image && !validatedImage) {
        socket.emit("message-error", { error: "Invalid image payload or format" });
        return;
      }

      if (!text && !validatedImage) return;

      // Upload image to Cloudinary if present
      let imageUrl = null;
      if (validatedImage) {
        try {
          imageUrl = await uploadImage(validatedImage);
        } catch (uploadErr) {
          console.error("Image upload failed:", uploadErr.message);
          imageUrl = null;
        }
      }

      if (!text && !imageUrl) {
        socket.emit("message-error", { error: "Invalid message payload or image upload failed" });
        return;
      }

      const serverMessageObj = {
        id: crypto.randomUUID(),
        conversationId,
        uid: socket.user.uid,
        sender: socket.user.username,
        text: text || "",
        image: imageUrl || null,
        timestamp: new Date().toISOString(),
        reactions: {},
      };

      // Save to MongoDB BEFORE broadcasting
      try {
        await Message.create(serverMessageObj);
      } catch (dbErr) {
        console.error("Message save failed:", dbErr.message);
        socket.emit("message-error", { error: "Failed to save message" });
        return;
      }

      // Update conversation lastMessage
      if (conversationId !== "global-chat") {
        try {
          await Conversation.findOneAndUpdate(
            { conversationId },
            {
              lastMessage: text || "(image)",
              lastMessageAt: new Date(),
            }
          );
        } catch (dbErr) {
          console.error("Conversation update failed:", dbErr.message);
        }
      }

      const clientMessage = formatMessageForClient(serverMessageObj);

      if (conversationId === "global-chat") {
        io.emit("receive-message", clientMessage);
      } else {
        io.to(conversationId).emit("receive-message", clientMessage);
      }
    } catch (err) {
      console.error("Error in send-message handler:", err.message);
      socket.emit("message-error", { error: "Server processing error" });
    }
  });

  // --- Disconnect ---
  socket.on("disconnect", () => {
    try {
      onlineUsers.delete(socket.id);
      if (getSocketsByUid(socket.user.uid).length === 0) {
        rateLimits.delete(socket.user.uid);
        // Update lastSeen in MongoDB
        User.findOneAndUpdate(
          { uid: socket.user.uid },
          { lastSeen: new Date() }
        ).catch((err) => console.error("lastSeen update failed:", err.message));
      }
      io.emit("online-users", getUniqueOnlineUsers());
      console.log(`Socket disconnected: ${socket.id} (${socket.user.username})`);
    } catch (err) {
      console.error("Error in disconnect handler:", err.message);
    }
  });
});

// Start server after MongoDB connection
async function startServer() {
  await connectDB();
  const PORT = process.env.PORT || 3000;
  httpServer.listen(PORT, () => console.log(`ORB server running on port ${PORT} (${process.env.NODE_ENV || "development"} mode)`));
}

// Graceful Shutdown Handlers
function gracefulShutdown(signal) {
  console.log(`Received ${signal}. Shutting down gracefully...`);
  httpServer.close(() => {
    console.log("HTTP server closed.");
    mongoose.connection.close(false, () => {
      console.log("MongoDB connection closed.");
      process.exit(0);
    });
  });
}

process.on("SIGINT", () => gracefulShutdown("SIGINT"));
process.on("SIGTERM", () => gracefulShutdown("SIGTERM"));

startServer().catch((err) => {
  console.error("Server startup failed:", err.message);
  process.exit(1);
});
const mongoose = require("mongoose");

const conversationSchema = new mongoose.Schema({
  conversationId: { type: String, required: true, unique: true, index: true },
  type: { type: String, enum: ["dm", "channel"], default: "dm" },
  participants: { type: [String], index: true },
  lastMessage: { type: String, default: "" },
  lastMessageAt: { type: Date, default: null },
}, { timestamps: true });

module.exports = mongoose.model("Conversation", conversationSchema);

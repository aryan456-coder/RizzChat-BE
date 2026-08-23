const mongoose = require("mongoose");
console.log("Message model loaded");
const messageSchema = new mongoose.Schema({
  id: { type: String, required: true, unique: true, index: true },
  conversationId: { type: String, required: true, index: true },
  uid: { type: String, required: true },
  sender: { type: String, required: true },
  text: { type: String, default: "" },
  image: { type: String, default: null },
  timestamp: { type: String, required: true },
  reactions: { type: mongoose.Schema.Types.Mixed, default: {} },
}, { timestamps: true });

messageSchema.index({ conversationId: 1, timestamp: 1 });

module.exports = mongoose.model("Message", messageSchema);

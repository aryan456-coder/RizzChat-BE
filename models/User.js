const mongoose = require("mongoose");

const userSchema = new mongoose.Schema({
  uid: { type: String, required: true, unique: true, index: true },
  username: { type: String, required: true },
  email: { type: String, default: "" },
  photoURL: { type: String, default: "" },
  lastSeen: { type: Date, default: Date.now },
}, { timestamps: true });

module.exports = mongoose.model("User", userSchema);

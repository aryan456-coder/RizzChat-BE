let { MongoClient } = require("mongodb");

let client = new MongoClient(process.env.MONGODB_URI);
client.connect();

let db = client.db("project1");

module.exports = {
  messageCollec: db.collection("messages"),
  photoCollec: db.collection("files"),
};

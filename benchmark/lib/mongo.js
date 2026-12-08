'use strict';
// Shared MongoDB access for the NoSQL cases. Set MONGO_URL to a local MongoDB; each case gets
// its own collection, seeded once per server start.
const { MongoClient } = require('mongodb');

const URL = process.env.MONGO_URL || 'mongodb://127.0.0.1:27019';
let clientPromise;
const seeded = new Map();

async function collection(name, seed) {
  clientPromise ??= MongoClient.connect(URL, { serverSelectionTimeoutMS: 2000 });
  const db = (await clientPromise).db('aegiscode-bench');
  if (!seeded.has(name)) {
    seeded.set(name, (async () => {
      await db.collection(name).deleteMany({});
      await db.collection(name).insertMany(seed.map((doc) => ({ ...doc })));
    })());
  }
  await seeded.get(name);
  return db.collection(name);
}

module.exports = { collection };

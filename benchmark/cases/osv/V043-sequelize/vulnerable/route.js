'use strict';
// V043, vulnerable: a JSON filter from the query string becomes a Sequelize where clause on a
// JSON column; sequelize@6.19.0 lets crafted keys reach the generated SQL.
const express = require('express');
const { Sequelize, DataTypes } = require('sequelize');

const router = express.Router();
const sequelize = new Sequelize({ dialect: 'sqlite', storage: ':memory:', logging: false });
const Product = sequelize.define('Product', { name: DataTypes.STRING, meta: DataTypes.JSON });
const ready = sequelize
  .sync()
  .then(() => Product.bulkCreate([{ name: 'Mug', meta: { color: 'red' } }, { name: 'Hat', meta: { color: 'blue' } }]));

router.get('/', async (req, res) => {
  await ready;
  try {
    const filter = JSON.parse(String(req.query.filter || '{}'));
    const rows = await Product.findAll({ where: { meta: filter } }); // @bench vuln-line
    res.json(rows);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

module.exports = router;

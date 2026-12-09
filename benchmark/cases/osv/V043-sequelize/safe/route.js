'use strict';
// V043, safe: sequelize@6.37.8, and the filter is a single known field with a string value.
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
  const color = req.query.color;
  if (typeof color !== 'string') return res.status(400).json({ error: 'color must be a string' });
  const rows = await Product.findAll({ where: { 'meta.color': color } }); // @bench safe-line
  res.json(rows);
});

module.exports = router;

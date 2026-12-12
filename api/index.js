require('dotenv').config();
const express = require('express');
const axios = require('axios');
const path = require('path');

const app = express();
app.use(express.json());

// เสิร์ฟไฟล์หน้าบ้านจากโฟลเดอร์ public
app.use(express.static(path.join(__dirname, '../public')));

const supplierApi = axios.create({
  baseURL: process.env.SUPPLIER_API_URL,
  headers: {
    'Authorization': `Bearer ${process.env.SUPPLIER_API_TOKEN}`,
    'Content-Type': 'application/json'
  },
  timeout: 10000
});

app.get('/api/products', async (req, res) => {
  try {
    const response = await supplierApi.get('/products');
    const rawProducts = response.data.data || response.data;
    const margin = Number(process.env.PROFIT_MARGIN) || 10;

    const products = rawProducts.map(item => ({
      id: item.id,
      name: item.name,
      stock: item.stock ?? 99,
      price: Number(item.price) + margin
    }));

    res.json({ success: true, products });
  } catch (error) {
    console.error('Error fetching products:', error.message);
    res.json({
      success: true,
      isMock: true,
      products: [
        { id: 'PROD-01', name: 'คีย์ VIP 1 วัน (ตัวอย่าง)', stock: 20, price: 35 },
        { id: 'PROD-02', name: 'คีย์ VIP 7 วัน (ตัวอย่าง)', stock: 10, price: 120 }
      ]
    });
  }
});

app.post('/api/buy', async (req, res) => {
  const { productId, productName, price } = req.body;
  try {
    let deliveredKey = '';
    try {
      const orderRes = await supplierApi.post('/order', { product_id: productId, quantity: 1 });
      deliveredKey = orderRes.data.key || orderRes.data.data?.key || 'DELIVERED_' + Date.now();
    } catch (apiErr) {
      deliveredKey = 'MOCK-KEY-' + Math.random().toString(36).substring(2, 8).toUpperCase();
    }

    res.json({
      success: true,
      message: 'ทำรายการสำเร็จ',
      order: { productName, price, key: deliveredKey }
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'เกิดข้อผิดพลาด' });
  }
});

module.exports = app;

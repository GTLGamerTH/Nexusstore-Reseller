require('dotenv').config();
const express = require('express');
const axios = require('axios');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, '../public')));

const MARGIN = Number(process.env.PROFIT_MARGIN) || 10;

const supplierApi = axios.create({
  baseURL: process.env.SUPPLIER_API_URL,
  headers: {
    Authorization: `Bearer ${process.env.SUPPLIER_API_TOKEN}`,
    'Content-Type': 'application/json'
  },
  timeout: 10000
});

// ดึงสินค้าจาก supplier แล้วบวกกำไร
async function getProducts() {
  const response = await supplierApi.get('/products');
  const raw = response.data.data || response.data;
  return raw.map(item => ({
    id: item.id,
    name: item.name,
    stock: item.stock ?? 99,
    price: Number(item.price) + MARGIN
  }));
}

app.get('/api/products', async (req, res) => {
  try {
    const products = await getProducts();
    res.json({ success: true, products });
  } catch (error) {
    console.error('Error fetching products:', error.message);
    // ข้อมูลตัวอย่างเพื่อให้หน้าเว็บยังแสดงผลได้ (สั่งซื้อไม่ได้)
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
  const { productId } = req.body || {};
  if (!productId) {
    return res.status(400).json({ success: false, message: 'ข้อมูลไม่ครบ' });
  }

  try {
    // หาราคาจากฝั่งเซิร์ฟเวอร์ ไม่เชื่อราคาที่ client ส่งมา
    const products = await getProducts();
    const product = products.find(p => String(p.id) === String(productId));
    if (!product) {
      return res.status(404).json({ success: false, message: 'ไม่พบสินค้า' });
    }

    const orderRes = await supplierApi.post('/order', {
      product_id: productId,
      quantity: 1
    });
    const key = orderRes.data.key || orderRes.data.data?.key;
    if (!key) throw new Error('Supplier did not return a key');

    res.json({
      success: true,
      message: 'ทำรายการสำเร็จ',
      order: { productName: product.name, price: product.price, key }
    });
  } catch (error) {
    console.error('Error buying:', error.message);
    res.status(502).json({
      success: false,
      message: 'ไม่สามารถทำรายการได้ในขณะนี้ กรุณาลองใหม่'
    });
  }
});

// รันในเครื่องเท่านั้น (บน Vercel ไม่ใช้ส่วนนี้)
if (require.main === module) {
  const port = process.env.PORT || 3000;
  app.listen(port, () => console.log(`http://localhost:${port}`));
}

module.exports = app;

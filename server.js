import app from './app.js';

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`API on http://localhost:${PORT}`);
  for (const name of ['MONGO_URI', 'JWT_SECRET']) console.log(`${name}: ${process.env[name] ? 'set' : 'MISSING'}`);
});

// index2.html 的內嵌腳本冒煙測試：用「什麼都接得住」的假 DOM 跑一遍，抓 ReferenceError／TypeError。
const fs = require('fs');
const html = fs.readFileSync(process.argv[2], 'utf8');
const m = html.match(/<script>\nconst S = [\s\S]*?<\/script>/);
if (!m) { console.error('找不到內嵌腳本'); process.exit(2); }
const code = m[0].replace(/^<script>/, '').replace(/<\/script>$/, '');
const handlers = [], raf = [];   // 頁面註冊的事件處理器與動畫回呼：載入後逐一呼叫，才會真的執行互動程式
const stub = () => new Proxy(function () {}, {
  get: (t, k) => k === Symbol.toPrimitive ? () => 0 : k === Symbol.iterator ? function* () {}
    : k === 'addEventListener' ? (type, fn) => handlers.push([type, fn]) : stub(),
  apply: () => stub(), construct: () => stub(),
  set: (t, k, v) => { if (/^on/.test(String(k)) && typeof v === 'function') handlers.push([k, v]); return true; },
});
const step = (state) => ({dataset: {state}, firstElementChild: {getBoundingClientRect: () => ({top: 0})}});
const doc = {
  getElementById: () => stub(), createElement: () => stub(), createElementNS: () => stub(),
  querySelectorAll: () => [step('time'), step('ransom'), step('vendor')],
  documentElement: {dataset: {theme: 'light'}, style: {}}, head: stub(), body: stub(), fonts: stub(),
};
global.document = doc;
global.window = global;
global.matchMedia = () => ({matches: false, addEventListener() {}});
global.getComputedStyle = () => ({getPropertyValue: () => '#000'});
global.localStorage = {getItem: () => null, setItem() {}};
global.addEventListener = (type, fn) => handlers.push([type, fn]);
global.requestAnimationFrame = fn => { raf.push(fn); return 0; };
global.performance = {now: () => 0};
global.devicePixelRatio = 1; global.innerHeight = 800; global.innerWidth = 1200;
// 載入後再把三種排列都畫一遍，並走過互動與圖表（這些都在頁面腳本的頂層作用域裡）
(0, eval)(code + `
for (const st of ['time', 'ransom', 'vendor']) { goTo(st, false); snap(); }
sel = 0; describe(0); nearest(10, 10); draw(); renderCharts();`);
// 事件處理器：滑鼠、觸控、鍵盤、主題切換、捲動、縮放，各用幾種輸入呼叫
for (const [type, fn] of handlers.slice()) {
  for (const key of ['ArrowRight', 'ArrowLeft', 'End', 'Home', 'PageDown', 'x']) {
    fn({clientX: 10, clientY: 10, key, preventDefault() {}});
  }
}
for (let i = 0; i < 5 && raf.length; i++) raf.splice(0).forEach(fn => fn(1e9));   // 跑完動畫與捲動回呼
console.log('ok');

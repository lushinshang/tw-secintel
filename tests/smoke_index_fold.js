// index.html 新聞「折疊同日同標題」假 DOM 測試：同時支援合成規格驗證與真實建置冒煙檢查。
const assert = require('assert');
const fs = require('fs');
global.assert = assert;

const html = fs.readFileSync(process.argv[2], 'utf8');
const mode = process.argv[3] || '--verify';
const m = html.match(/<script>\nconst D = [\s\S]*?<\/script>/);
if (!m) { console.error('找不到內嵌腳本'); process.exit(2); }
const code = m[0].replace(/^<script>/, '').replace(/<\/script>$/, '');

class Node {
  constructor(tag) {
    this.tag = tag;
    this.attrs = {};
    this.children = [];
    this.style = { setProperty() {} };
    this.classList = {
      add: c => {
        const cur = new Set(String(this.attrs.class || '').split(/\s+/).filter(Boolean));
        cur.add(c);
        this.attrs.class = [...cur].join(' ');
      },
    };
    this.hidden = false;
    this.value = '';
    this.open = false;
  }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
    if (k === 'hidden') this.hidden = v !== 'false' && v !== false;
  }
  getAttribute(k) { return this.attrs[k]; }
  append(...kids) {
    for (const k of kids) {
      if (k === null || k === undefined || k === false || k === '') continue;
      this.children.push(typeof k === 'object' ? k : String(k));
    }
  }
  replaceChildren(...kids) { this.children = []; this.append(...kids); }
  get textContent() { return this.children.map(c => typeof c === 'string' ? c : c.textContent).join(''); }
  set textContent(v) { this.children = v === null || v === undefined || v === '' ? [] : [String(v)]; }
  scrollIntoView() {}
}

const byId = new Map();
const getEl = id => {
  if (!byId.has(id)) {
    const n = new Node('div');
    n.attrs.id = id;
    byId.set(id, n);
  }
  return byId.get(id);
};

global.document = {
  getElementById: getEl,
  createElement: tag => new Node(tag),
  createElementNS: (_, tag) => new Node(tag),
  documentElement: { dataset: { theme: 'dark' } },
};
global.window = global;
global.localStorage = { getItem: () => null, setItem() {} };
global.scrollTo = () => {};
global.innerWidth = 1200;

const harness = `
const hasClass = (n, cls) => String(n.attrs.class || '').split(/\\s+/).includes(cls);
const findAll = (root, pred, out = []) => {
  if (!root || typeof root === 'string') return out;
  if (pred(root)) out.push(root);
  for (const c of root.children) findAll(c, pred, out);
  return out;
};
const clickSeg = (boxId, label) => {
  const btn = findAll(document.getElementById(boxId), n => n.tag === 'button' && n.textContent === label)[0];
  assert(btn, boxId + ' 找不到按鈕：' + label);
  btn.onclick();
};

// 先驗預設總覽頁
assert.strictEqual(state.view, 'home');
assert.strictEqual(state.fold, '逐則');
assert.strictEqual(document.getElementById('bar').hidden, true);
const homeNewsTextBefore = findAll(document.getElementById('list'), n => n.tag === 'button' && n.textContent.includes('新聞'))[0].textContent;

if (${JSON.stringify(mode)} === '--smoke') {
  for (const label of ['新聞', '漏洞警示', '公司重訊', '官方資訊', '趨勢']) {
    clickSeg('views', label);
    assert.strictEqual(document.getElementById('fold').hidden, label !== '新聞');
  }
  clickSeg('views', '新聞');
  const flatCount = findAll(document.getElementById('list'), n => n.tag === 'li').length;
  clickSeg('fold', '折疊同日同標題');
  const foldRows = findAll(document.getElementById('list'), n => n.tag === 'li');
  assert(foldRows.length <= flatCount, '折疊後列數應 <= 逐則列數');
  clickSeg('views', '總覽');
  const homeNewsTextAfter = findAll(document.getElementById('list'), n => n.tag === 'button' && n.textContent.includes('新聞'))[0].textContent;
  assert.strictEqual(homeNewsTextAfter, homeNewsTextBefore);
} else {
  // 1. 預設進入新聞為「逐則顯示」，切去其他分頁 #fold 應隱藏
  clickSeg('views', '漏洞警示');
  assert.strictEqual(document.getElementById('fold').hidden, true);
  clickSeg('views', '新聞');
  assert.strictEqual(document.getElementById('fold').hidden, false);
  assert.strictEqual(state.fold, '逐則');
  const flatLis = findAll(document.getElementById('list'), n => n.tag === 'li');
  assert.strictEqual(flatLis.length, 60, '逐則模式應先受 60 列上限控制');
  assert.strictEqual(findAll(document.getElementById('list'), n => hasClass(n, 'more'))[0].textContent, '顯示更多（還有 78 則）');
  assert.strictEqual(findAll(document.getElementById('list'), n => hasClass(n, 'folded')).length, 0);

  // 2. 切到「折疊同日同標題」：驗證分組條件與 60 列上限
  clickSeg('fold', '折疊同日同標題');
  assert.strictEqual(state.fold, '折疊');

  const lis = findAll(document.getElementById('list'), n => n.tag === 'li');
  assert.strictEqual(lis.length, 60, '折疊後再套 60 列上限應顯示 60 列');
  const moreBtn = findAll(document.getElementById('list'), n => hasClass(n, 'more'))[0];
  // 合成資料共 65 組跨媒體同日同標 + 2 筆 UDN 同日同標異稿號 + 2 筆不同日 + 4 筆標點差異(2對) = 73 列 -> 顯示 60，剩 13 則
  assert.strictEqual(moreBtn.textContent, '顯示更多（還有 13 則）', moreBtn.textContent);

  const foldedLis = lis.filter(n => hasClass(n, 'folded'));
  const target64 = foldedLis.find(n => n.textContent.includes('跨媒體資安測試標題 64'));
  assert(target64, '找不到跨媒體資安測試標題 64 折疊群組');
  assert(target64.textContent.includes('同日同標題 · 2 個連結'));
  assert(target64.textContent.includes('新增'), '群組內任一筆為新增時，群組應帶新增標籤');
  const foldItems = findAll(target64, n => hasClass(n, 'fold-item'));
  assert.strictEqual(foldItems.length, 2);
  const srcs = foldItems.map(n => findAll(n, c => hasClass(c, 'fold-src'))[0].textContent).sort();
  assert.deepStrictEqual(srcs, ['中央社', '聯合新聞網']);
  const hrefs = foldItems.map(n => findAll(n, c => c.tag === 'a')[0].attrs.href);
  assert.strictEqual(hrefs.length, 2);
  assert.notStrictEqual(hrefs[0], hrefs[1]);

  // 展開更多確認非跨媒體重複不被誤折疊：
  moreBtn.onclick();
  const allLis = findAll(document.getElementById('list'), n => n.tag === 'li');
  assert.strictEqual(allLis.length, 73);
  const allFolded = allLis.filter(n => hasClass(n, 'folded'));
  assert.strictEqual(allFolded.length, 65, '應僅 65 組跨媒體同日同標題被折疊');
  const flatItems = allLis.filter(n => !hasClass(n, 'folded'));
  assert.strictEqual(flatItems.length, 8, '單一來源異稿號(2)+不同日(2)+標點差異 .NET(2)+逗號差異(2) 應保持 8 筆逐則');

  // 3. 驗證篩選順序：先篩來源「聯合新聞網」，原本 65 組跨媒體折疊全數解散成逐則
  clickSeg('source', '聯合新聞網');
  const udnLis = findAll(document.getElementById('list'), n => n.tag === 'li');
  assert.strictEqual(udnLis.filter(n => hasClass(n, 'folded')).length, 0, '篩單一來源後不應誤折疊');
  assert.strictEqual(udnLis.length, 60);
  assert.strictEqual(findAll(document.getElementById('list'), n => hasClass(n, 'more'))[0].textContent, '顯示更多（還有 10 則）');

  // 4. 驗證切回總覽頁，統計口徑維持原始筆數（138 則，非折疊後的 73 列）
  clickSeg('views', '總覽');
  const homeNewsTextAfter = findAll(document.getElementById('list'), n => n.tag === 'button' && n.textContent.includes('新聞'))[0].textContent;
  assert.strictEqual(homeNewsTextAfter, homeNewsTextBefore);
  assert(homeNewsTextAfter.includes('近 14 天 138 則'), homeNewsTextAfter);
}
console.log('ok');
`;

(0, eval)(code + '\n' + harness);

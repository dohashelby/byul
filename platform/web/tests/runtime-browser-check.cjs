const { chromium } = require(process.env.PLAYWRIGHT_MODULE ?? 'playwright-core');
const fs = require('fs');
const { join } = require('path');


// Run against a loopback platform populated with synthetic data and the two named fixture roles.
const [dest, revision, mode = 'audit'] = process.argv.slice(2);
const base = 'http://127.0.0.1:' + (process.env.RUNTIME_FIXTURE_PORT ?? '18723');
const password = process.env.RUNTIME_FIXTURE_PASSWORD;
if (!dest || !revision || !password || !/^http:\/\/127\.0\.0\.1:\d+$/.test(base)) {
  throw Error('Set the synthetic fixture password and loopback port, then give an output folder and revision.');
}
const records=[], misses=[], audit=[];
const v2 = mode === 'v2';
const banned=/TODO|FIXME|\bdebug\b|\bplaceholder\b|\$\.|#\d{3}\b|is missing|\bstale\b|not_collected|\b[a-z]+_[a-z_]+\b|손상(?:된)?\s*줄|열림|현재\s*근거|평가\s*오류|트리거|\(drift\)/i;
const screens=[
 ['현황','/dashboard'], ['차단내역','/runtime/blocked?section=network'], ['엔진미전달','/runtime/blocked?section=requests'],
 ['파일차단시도','/runtime/blocked?section=files'], ['실행거부시도','/runtime/blocked?section=execs'],
 ['요청목록','/runtime/requests'], ['수집상태','/runtime/observe/collectors'], ['탐지알림','/runtime/alerts'],
 ['Hubble','/runtime/observe/hubble'], ['Tetragon','/runtime/observe/tetragon'], ['대상엔진','/runtime/target'],
 ['적용정책','/runtime/policy'], ['엔진단계','/runtime/observe/phases'], ['점검범위','/runtime/observe/checks'],
 ['Cilium정책','/runtime/enforce/cilium'], ['Tetragon정책','/runtime/enforce/tetragon'], ['LAB','/runtime/enforce/lab'],
 ['운영요청','/runtime/operations'], ['재검증','/runtime/revalidation'], ['런타임개요','/runtime/overview'],
 ['사건로그','/runtime/events'], ['설정','/runtime/settings'],
];
async function sanitize(page) {
 await page.evaluate(()=>{
   function redact(text) {
    return text.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g,'[주소 가림]')
      .replace(/(?:\/mnt\/c\/Users\/|[A-Z]:\/Users\/|\/Users\/)[^\s"'<>]+/gi,'[개인 경로 가림]')
      .replace(/(?<![0-9])\d{12}(?![0-9])/g,'[식별자 가림]');
   }
   const walker=document.createTreeWalker(document.querySelector('#root'),NodeFilter.SHOW_TEXT);
   while(walker.nextNode()) {
    const n=walker.currentNode;
    const safe=redact(n.data);
    if(n.data!==safe) n.data=safe;
   }
 });
}
async function inspect(page) {
 return page.evaluate(pattern=>{
  const root=document.querySelector('main');
  if(!root) return [];
  const re=new RegExp(pattern,'i');
  const walker=document.createTreeWalker(root,NodeFilter.SHOW_TEXT);
  const found=new Set();
  while(walker.nextNode()) {
   const node=walker.currentNode;
   const parent=node.parentElement;
   const text=node.textContent.trim();
   if(text && parent && !parent.closest('[data-identifier],details:not([open]) > :not(summary),[hidden],[aria-hidden=true]') &&
     parent.getClientRects().length && getComputedStyle(parent).visibility!=='hidden' && re.test(text)) found.add(text);
  }
  return [...found].sort();
 },banned.source);
}

async function visit(page,name,path,role,width,theme) {
 try {
  await page.goto(base+path,{waitUntil:"domcontentloaded",timeout:10000});
  if(name==='사건상세') await page.getByRole('region',{name:'사건 판정'}).waitFor({timeout:3500});
  if(name==='요청상세') await page.getByRole('region',{name:'요청 판정 요약'}).waitFor({timeout:3500});
  if(name==='현황'||name==='런타임개요') await page.getByRole('heading',{name:'결과별 추이'}).waitFor({timeout:3500});
  await page.getByText(/불러오는 중/).first().waitFor({state:'detached',timeout:2000}).catch(()=>{});
  await page.waitForTimeout(125);
  if(name==='운영요청') await page.waitForTimeout(350);
  const root=page.locator('main').first();
  if(!await root.innerText()) throw Error('본문 비어 있음');
  if(name==='사건상세'||name==='요청상세'){
    const panel=page.getByRole('complementary',{name:'상세'});
    const expected=role==='evidence_exporter';
    const raw=await panel.getByRole('tab',{name:/^원본/}).count();
    if(Boolean(raw)!==expected) throw Error('원본 탭 권한 불일치');
  }
  await sanitize(page);
  const violations=await inspect(page);
  const emptyPanels=await page.locator('[data-panel-body]').evaluateAll(nodes=>nodes.filter(n=>/^[-–—]?$/.test(n.innerText.trim())).length);
  const chartHeight = name === '현황'
    ? await page.getByRole('heading', { name: '결과별 추이' })
      .locator('xpath=ancestor::article').locator('.recharts-responsive-container')
      .evaluate((chart) => Math.round(chart.getBoundingClientRect().height * window.devicePixelRatio))
    : null;
  if (width === 1920 && chartHeight !== null && chartHeight < 220) throw Error('발표용 차트 높이 미달');
  const recentBottom = name === '현황'
    ? await page.getByRole('heading', { name: '최근 중요 사건' }).locator('xpath=ancestor::article')
      .evaluate((panel) => Math.round(panel.getBoundingClientRect().bottom * window.devicePixelRatio))
    : null;
  let attributionCounts = null;
  if (name === "현황") {
    const text = await page.getByRole("link", { name: "요청 귀속 목록 보기" }).innerText();
    const counts = text.match(/단독\s+(\d+)\s*탐지 (\d+)건 중 · 후보 (\d+) · 모름 (\d+)/);
    if (counts) {
      const [sole, detections, candidates, unknown] = counts.slice(1).map(Number);
      if (sole + candidates + unknown > detections) throw Error("귀속 합계가 탐지 수를 초과합니다.");
      attributionCounts = { sole, detections, candidates, unknown };
    }
  }
  let requestsGap = null;
  if (name === "요청목록") {
    requestsGap = await page.getByRole("heading", { name: "요청 기록" }).locator("xpath=ancestor::article").evaluate((panel) =>
      Math.round(panel.querySelector("table").getBoundingClientRect().top - panel.querySelector("header").getBoundingClientRect().bottom));
    if (requestsGap > 12) throw Error("요청 패널 머리줄 아래 빈 행이 남았습니다.");
  }
  audit.push({ name, role, width, theme, violations, emptyPanels, chartHeight, recentBottom, attributionCounts, requestsGap });
  if(mode==='audit') return;
  const file = [role, name, width, theme, ...(v2 ? ['v2'] : [])].join('_') + '.png';
  await page.screenshot({path:join(dest,file),animations:'disabled',timeout:12000});
  const data=fs.readFileSync(join(dest,file));
  if(data.readUInt32BE(16)!==width||data.readUInt32BE(20)!==(width===1920?1080:900)) throw Error('PNG 크기 불일치');
  records.push([file,role,path.split('?')[0],width,theme]);
 } catch(e){misses.push([role,name,width,theme,String(e.message).split('\n')[0]].join(' · '));}
}
(async()=>{
 fs.mkdirSync(dest,{recursive:true});
 const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,headless:true,args:['--no-sandbox']});
 try {
  for(const role of ['viewer','evidence_exporter']) {
   for(const [width,theme] of (mode==='audit'?[[1440,'밝게']]:[[1440,'밝게'],[1920,'밝게'],...(!v2 && role==='viewer'?[[1920,'어둡게']]:[])])) {
    const ctx = await browser.newContext({
      viewport: width === 1440 ? { width: 1440, height: 900 } : { width: 1536, height: 864 },
      deviceScaleFactor: width === 1440 ? 1 : 1.25,
      colorScheme: theme === '어둡게' ? 'dark' : 'light',
    });
    const auth = await ctx.request.post(base + '/api/auth/login', { data: { username: role, password } });
    if (!auth.ok()) throw Error("합성 로그인 실패");
    const meta = await (await ctx.request.get(base + '/api/meta')).json();
    if (meta.runtime_connection !== "example") throw Error("예시 자료 연결이 아닙니다.");
    const results=await (await ctx.request.get(base+'/api/runtime/events')).json();
    const reqs=await (await ctx.request.get(base+'/api/runtime/requests')).json();
    const event=results.items?.find(e=>e.source==='tetragon' && e.native?.record?.attribution_state==='sole');
    const request=reqs.items?.[0];
    if(!event||!request) throw Error('합성 상세 입력 없음');
    const details=[['사건상세','/runtime/events?sel='+encodeURIComponent(event.event_id)],['요청상세','/runtime/requests?sel='+encodeURIComponent(request.request_id)]];
    const list = v2
      ? screens.filter(([name]) => (width === 1440 ? ['요청목록', '대상엔진'] : ['현황', '차단내역']).includes(name))
      : width === 1440 ? [...screens, ...details] : theme === '어둡게' ? [screens[0]] : [screens[0], screens[1], ...details];
    const page=await ctx.newPage();
    for(const [name,path] of list) await visit(page,name,path,role,width,theme);
    await ctx.close();
   }
  }
 } finally {
  await browser.close();
  if (v2) {
    const manifest = join(dest, '목록.md');
    const marker = '## 마무리 v2 캡처';
    const original = fs.existsSync(manifest) ? fs.readFileSync(manifest, 'utf8').split(marker)[0].trimEnd() : '# 런타임 개편 합성 화면';
    const lines = [original, '', marker, '', '로컬 판본 ' + revision + '.', '',
      '| 파일 | 역할 | 주소 | 너비 | 테마 |', '|---|---|---|---:|---|',
      ...records.map((row) => '| ' + row.join(' | ') + ' |'), '', '미캡처 ' + misses.length + '건.', ...misses.map((miss) => '- ' + miss)];
    fs.writeFileSync(manifest, lines.join('\n') + '\n');
  } else if (mode !== 'audit') {
   const lines=['# 런타임 개편 합성 화면','', '로컬 판본 '+revision+' · 같은 합성 자료의 조회자와 반출 역할.', '1920×1080은 1536×864 CSS 뷰포트를 1.25배로 렌더링했습니다.','', '| 파일 | 역할 | 주소 | 너비 | 테마 |','|---|---|---|---:|---|',...records.map(r=>'| '+r.join(' | ')+' |'),'','## 미캡처','',...(misses.length?misses.map(m=>'- '+m):['- 없음'])];
   fs.writeFileSync(join(dest,'목록.md'),lines.join('\n')+'\n');
  }
  fs.writeFileSync(join(dest, '화면검사-'+mode+'.json'),JSON.stringify({records:records.length, misses, audit},null,2));
  console.log(JSON.stringify({records:records.length,misses,checked:audit.length,findings:audit.filter(x=>x.violations.length).map(x=>[x.name,x.role,x.violations.length])}));
  if (misses.length || audit.some((row) => row.violations.length || row.emptyPanels)) process.exitCode = 1;
 }
})().catch(e=>{console.error(e.message);process.exitCode=1});

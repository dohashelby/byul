const assert=require("node:assert/strict");
const fs=require("node:fs");
const path=require("node:path");
const http=require("node:http");
const crypto=require("node:crypto");
const {chromium}=require(process.env.PLAYWRIGHT_MODULE ?? "playwright-core");
const [baseline, current, out]=process.argv.slice(2);
if (!baseline || !current || !out) throw Error("Usage: node tests/runtime-mantine-browser.cjs BASELINE_DIST CURRENT_DIST OUTPUT");
fs.mkdirSync(out,{recursive:true});
const fixtures=path.resolve(__dirname,"../../../contracts/examples");
const status=JSON.parse(fs.readFileSync(path.join(fixtures,"runtime-status.json")));
for (const collector of status.collectors) {
  if (collector.source === "hubble" || collector.source === "tetragon") collector.source = "observation_feed_" + collector.source;
}
const source={kind:"runtime",mode:"example",detail:null};
const now=Date.parse("2026-12-08T07:00:00Z");
const fixtureId = (index) => `synthetic-${index}`;
const requestId = "a".repeat(32);
const revalidationExample = JSON.parse(fs.readFileSync(path.join(fixtures,"revalidation-request.json")));
const revalidation = [
  { ...revalidationExample, revalidation_id:"synthetic-revalidation-a", status:"open" },
  { ...revalidationExample, revalidation_id:"synthetic-revalidation-b", status:"open" },
  { ...revalidationExample, revalidation_id:"synthetic-revalidation-c", status:"closed", event:"condition_cleared" },
];
const raw=fs.readFileSync(path.join(fixtures,"runtime-events.jsonl"),"utf8").trim().split("\n").map(JSON.parse);
const gateway=raw.find(e=>e.source==="gateway"), tetragon=raw.find(e=>e.source==="tetragon"), hubble=raw.find(e=>e.source==="hubble");
const outcomes=[...Array.from({length:36},()=>"allowed"),"denied","denied","denied","invalid","invalid","engine_rejected","error"];
const events=outcomes.map((outcome,index)=>{
  const ts=new Date(now-2500000+index*55000+Math.round(Math.sin(index/4)*150000)).toISOString();
  return {...gateway,event_id:fixtureId(index),recorded_at:ts,occurred_at:ts,data_origin:"EXAMPLE",outcome,
    scope:{...gateway.scope,environment:"합성",request_id:undefined},native:{record:null},observation:null};
});
const labReport=JSON.parse(fs.readFileSync(path.join(fixtures,"runtime-lab-report.json")));
const allowed=outcomes.map((outcome,index)=>({request_id:(index+1).toString(16).padStart(32,"a"),recorded_at:events[index].recorded_at,
  target_ref:events[index].target_ref,outcome,delivery_attempted:outcome==="allowed",data_origin:"EXAMPLE",
  reason_code:outcome==="denied"?"POLICY_DENIED":outcome==="invalid"?"UNSUPPORTED_FIELD":null}));
for(const [index,[sample,kind,outcome,attr]] of [
  [tetragon,"process_exec","detected","sole"],[hubble,"network","blocked",null],
  [tetragon,"file_access","detected","candidate"],[tetragon,"process_exit","detected","unknown"],
  [tetragon,"process_exec","detected","sole"],
].entries()) {
  const ts=new Date(now-70000-index*85000).toISOString();
  events.push({...sample,event_id:fixtureId(100+index),recorded_at:ts,occurred_at:ts,data_origin:"EXAMPLE",outcome,
    scope:{...sample.scope,environment:"합성",request_id:null},observation:{...sample.observation,kind},rule_ref:null,
    native:{record:attr?{attribution_state:attr,coverage:{state:"ok"}, request_attribution:{request:{candidates:[{request_id:requestId}]}}}:{verdict_drop_reason:"POLICY_DENIED"}}});
}
const user={id:"합성 계정",role:"viewer",must_change:false,default_password:false,password_change_required:false};
const mock={
  "/api/meta":{example_mode:true,contracts_version:"0.2",sources:[source],runtime_connection:"example"},
  "/api/auth/me":{login_enabled:true,user,csrf_token:"synthetic-fixture"},
  "/api/inputs/policy-preview":{document:{verification:{values:{}}},errors:[],warnings:[],gaps:[],connected:[],pack_available:false,engine_executed:false},
  "/api/inputs/catalog":{available:false,reason:"합성 입력 카탈로그",pack:{id:"PACK-BASELINE",revision:34},versions:[],bindings:[],parameters:{},fixed_values:{},limitations:[]},
  "/api/overview":{status:{item:status,source},requests:null,open_revalidation:2,latest_verification:null},
  "/api/update/revalidation":{items:revalidation,invalid:[],source},
  "/api/runtime/phase-timeline":{entries:[],collector:{state:"example",written_at:new Date(now).toISOString(),fresh:true},
    extraction:{engine:"vllm",support_level:"example",limitations:[]},data_origin:"synthetic",source},
  "/api/runtime/checks":{items:[],selected_count:0,excluded_count:0,pack_revision:1,mapping_version:"예시",source},
  "/api/runtime/tetragon-status":{item:{schema_version:"runtime-tetragon-state/1.0",state:"ok",fresh:true,
    generated_at:new Date(now).toISOString(),error:null,policies:[],capabilities:[],transitions:[],verifications:[]},source},
  "/api/runtime/operations":{actor:{id:user.id,role:user.role},items:[],agents:[],lab_self_approval:false,monitor_seconds:60},
  "/api/runtime/route-audit":{state:"not_configured",item:null},
  "/api/runtime/lab-report":{item:labReport,source},
  "/api/runtime/status":{item:status,source},
  "/api/runtime/summary":{counts:{error:1,allowed:36,denied:3},source},
  "/api/runtime/events":{items:events,source,invalid:[]},
  "/api/runtime/requests":{items:allowed,source,invalid:[]},
  "/api/runtime/gpu-status":{item:{state:"not_configured",fresh:false},source},
};
function serve(dir) {
  const server=http.createServer((req,res)=>{
    const u=new URL(req.url,"http://localhost");
    if(u.pathname.startsWith("/api/")) {
      res.setHeader("Content-Type","application/json");
      const anon=u.pathname==="/api/auth/me" && req.headers.cookie?.includes("anon=1");
      const cookie = req.headers.cookie;
      const role = cookie?.includes("approver=1") ? "approver" : cookie?.includes("exporter=1") ? "evidence_exporter" : "viewer";
      let body = mock[u.pathname] ?? {items:[],invalid:[],source};
      if (u.pathname === "/api/auth/me") body = anon ? {login_enabled:true,user:null} : {...body,user:{...user,role}};
      if (u.pathname === "/api/runtime/operations") body = {...body,actor:{...body.actor,role}};
      if (u.pathname === "/api/runtime/events" && role === "viewer") {
        body = {...body, items:events.map(event => event.source === "tetragon"
          ? {...event,native:{record:{attribution_state:event.native.record.attribution_state,coverage:event.native.record.coverage}}}
          : event)};
      }
      res.end(JSON.stringify(body));
      return;
    }
    const file=path.join(dir,u.pathname.startsWith("/assets/")?u.pathname:"/index.html");
    res.setHeader("Content-Type",{".js":"text/javascript",".css":"text/css",".html":"text/html"}[path.extname(file)]??"application/octet-stream");
    fs.createReadStream(file).on("error",()=>{res.statusCode=404;res.end();}).pipe(res);
  });
  return new Promise(resolve=>server.listen(0,"127.0.0.1",()=>resolve(server)));
}
const hash=bytes=>crypto.createHash("sha256").update(bytes).digest("hex");
(async()=>{
  const servers = [await serve(baseline), await serve(current)];
  const origins = servers.map(server => "http://127.0.0.1:"+server.address().port);
  const browser = await chromium.launch({executablePath:process.env.CHROME_BIN,headless:true});
  const report = {outsideRequests:[],errors:[],isolation:{},captures:[],inspections:[],shellComparisons:[],baselineChecks:[]};
  const sizes = [
    {name:"1440",viewport:{width:1440,height:900},deviceScaleFactor:1},
    {name:"1920_125",viewport:{width:1536,height:864},deviceScaleFactor:1.25},
  ];
  async function view(index, route, {scheme="light",role="viewer", size=sizes[0]}={}) {
    const ctx = await browser.newContext({viewport:size.viewport,deviceScaleFactor:size.deviceScaleFactor,colorScheme:scheme,timezoneId:"Asia/Seoul"});
    const roleCookie = {anonymous:"anon", evidence_exporter:"exporter", approver:"approver"}[role];
    if (roleCookie) await ctx.addCookies([{name:roleCookie,value:"1",url:origins[index]}]);
    const page = await ctx.newPage();
    page.setDefaultTimeout(5500);
    await page.clock.setFixedTime(new Date(now));
    await page.route("**/*", request => {
      if (new URL(request.request().url()).origin === origins[index]) return request.continue();
      report.outsideRequests.push(new URL(request.request().url()).hostname);
      return request.abort();
    });
    page.on("pageerror", error => report.errors.push(error.message));
    await page.goto(origins[index]+route,{waitUntil:"networkidle"});
    return {page,ctx};
  }
  async function compare(route, selector, role="viewer") {
    const hashes = [];
    for (const index of [0,1]) {
      const {page,ctx} = await view(index,route,{role});
      try {
        const element = page.locator(selector).first();
        await element.waitFor();
        await page.evaluate(() => document.fonts.ready);
        const image = await element.screenshot({animations:"disabled",scale:"css"});
        hashes.push(hash(image));
        const token = await page.locator("html").evaluate(el => getComputedStyle(el).getPropertyValue("--mantine-color-byul-9").trim());
        assert.equal(token,"","Mantine tokens escaped into document root");
      } finally { await ctx.close(); }
    }
    assert.equal(hashes[0],hashes[1],route);
    return hashes[0];
  }
  async function shellPair(name, route, role="viewer") {
    const files = [];
    const folder = path.join(out,"셸_전후");
    fs.mkdirSync(folder,{recursive:true});
    for (const [index, suffix] of [[0,"전"],[1,"후"]]) {
      const {page,ctx}=await view(index,route,{role});
      try {
        const main = page.locator("main");
        await main.waitFor();
        if (route.endsWith("/new")) await main.locator("input").first().waitFor();
        await page.evaluate(() => document.fonts.ready);
        const filename = `${name}_${suffix}.png`;
        const bytes = await page.screenshot({path:path.join(folder,filename),animations:"disabled",scale:"css"});
        files.push({file:filename,sha256:hash(bytes)});
      } catch (error) {
        throw new Error(`${route} (build ${index}): ${report.errors.join("; ")}`, {cause:error});
      } finally { await ctx.close(); }
    }
    assert.equal(files[0].sha256,files[1].sha256,route);
    report.shellComparisons.push({route,role,files,identical:true});
  }
  async function headingLeft(page) {
    const title = page.locator("main :is(h1,h2,h3):visible").first();
    await title.waitFor();
    return {title: (await title.textContent()).trim(), x: (await title.boundingBox()).x};
  }
  async function inspect(page, kind, scheme, size, role) {
    const root = page.locator(".runtime-mantine");
    const data = await root.evaluate((el, kind) => {
      const rows = Array.from(el.querySelectorAll("[data-runtime-align]")).filter(n => !n.closest("[data-runtime-align=title] [data-runtime-align=filters]"));
      const x = Object.fromEntries(rows.map(n => [n.getAttribute("data-runtime-align"),n.getBoundingClientRect().left]));
      const visual = el.querySelector("[data-runtime-align=chart]");
      const recent = el.querySelector("[data-runtime-align=table]");
      const title = el.querySelector("h1");
      const metrics = [...el.querySelectorAll("[data-runtime-align=metrics] > div > a:first-child")];
      const chartAndText = metrics.map(metric => {
        const svg = metric.querySelector("svg");
        if (!svg) return null;
        const value = metric.firstElementChild.children[1];
        const range = document.createRange();
        range.selectNodeContents(value);
        return svg.getBoundingClientRect().left - range.getBoundingClientRect().right;
      });
      const borders = ["filters","status"].map(k => el.querySelector(`[data-runtime-align=${k}]`)).filter(Boolean)
        .map(n => Number.parseFloat(getComputedStyle(n).borderTopWidth));
      const textSizes = [...el.querySelectorAll("p, dd, a, span")].filter(n => n.textContent.trim()==="미수집" && !n.firstElementChild && !n.closest("[data-runtime-align=metrics]"))
        .map(n => parseFloat(getComputedStyle(n).fontSize));
      const badges = [...el.querySelectorAll(".mantine-Badge-root")];
      const indicators = [...el.querySelectorAll("[data-runtime-status]")];
      const marker = [...el.querySelectorAll("header *, h1 + *, h1 ~ *, .mantine-Badge-root")].find(n=>n.textContent.trim()==="예시 데이터");
      const detection = el.querySelector('[data-runtime-status="detected"]');
      const tableRow = el.querySelector("table tbody tr");
      const heading = el.querySelector("table tbody td:nth-child(3) button");
      const colorSample = detection ? getComputedStyle(detection.querySelector("path")).stroke : "";
      const lookup = document.createElement("span");
      (detection ?? el).append(lookup);
      lookup.style.color = "var(--indicator-orange)";
      const orange = getComputedStyle(lookup).color;
      lookup.remove();
      const luminance = (color) => {
        const values = color.match(/[0-9.]+/g).slice(0,3).map(Number);
        return values.map((part) => part / 255).map((part) => part <= .04045
          ? part / 12.92 : ((part + .055) / 1.055) ** 2.4)
          .reduce((l, part, index) => l + part * [.2126,.7152,.0722][index],0);
      };
      const contrasts = [detection, el.querySelector('[data-runtime-status="sole"]')].map((indicator) => {
        const style = getComputedStyle(indicator);
        let surface = indicator.parentElement;
        while (surface && getComputedStyle(surface).backgroundColor === "rgba(0, 0, 0, 0)") surface=surface.parentElement;
        const values = [luminance(style.color),luminance(getComputedStyle(surface).backgroundColor)];
        return (Math.max(...values) + .05) / (Math.min(...values) + .05);
      });
      return { x, bottom:visual?.getBoundingClientRect().bottom ?? 0, viewport:innerHeight,
        recentTop:recent?.getBoundingClientRect().top,
        tableRow:tableRow?.getBoundingClientRect().height ?? null,
        tableTitleWeight:heading && getComputedStyle(heading).fontWeight,
        title: title?.textContent, borders, chartAndText, textSizes,
        oneExample:[...new Set(badges.filter(n=>n.textContent.trim()==="예시 데이터"))].length, markerSize: marker && parseFloat(getComputedStyle(marker).fontSize),
        colorSample, orange, contrasts,
        indicatorsBare: indicators.length > 0 && indicators.every(n => {
          const style = getComputedStyle(n);
          return n.tagName === "SPAN" && style.backgroundColor === "rgba(0, 0, 0, 0)"
            && style.borderTopWidth === "0px" && style.paddingInlineStart === "0px" && style.alignItems === "center";
        }),
        solePlain: el.querySelector('[data-runtime-status="sole"] > strong') !== null
          && el.querySelector('[data-runtime-status="sole"] svg') === null,
        markerCorner: parseFloat(getComputedStyle(marker).borderTopLeftRadius),
        hasExampleRow:[...el.querySelectorAll("tbody tr span")].some(n => n.textContent.trim()==="예시"),
        theme:el.querySelector("[data-mantine-color-scheme]")?.dataset.mantineColorScheme };
    },kind);
    const aligned = [...Object.values(data.x)];
    assert(Math.max(...aligned)-Math.min(...aligned) <= 1,JSON.stringify(data.x));
    assert.deepEqual(data.borders,kind==="현황" ? [0,1] : data.borders.map(()=>0));
    assert(data.textSizes.every(n=>n<=14));
    assert.equal(data.oneExample,1);
    assert(data.markerSize>=12 && data.markerCorner <= 4);
    assert(data.indicatorsBare && data.solePlain);
    assert.equal(data.hasExampleRow,kind === "현황");
    assert.equal(data.theme,scheme);
    assert.equal(data.colorSample,data.orange);
    assert(data.contrasts.every((ratio) => ratio >= 4.5), JSON.stringify(data.contrasts));
    assert(data.tableRow <= 44);
    const visibleViolations = await root.evaluate((el) => {
      const blocked = /TODO|FIXME|\bdebug\b|\bplaceholder\b|\$\.|#\d{3}\b|is missing|\bstale\b|not_collected|\b[a-z]+_[a-z_]+\b/i;
      const walk = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
      const findings = [];
      while (walk.nextNode()) {
        const node = walk.currentNode;
        const parent = node.parentElement;
        if (parent?.getClientRects().length && !parent.closest('[data-identifier], [aria-hidden="true"], details:not([open]) > :not(summary), style')
            && blocked.test(node.nodeValue.trim())) findings.push(node.nodeValue.trim());
      }
      return findings;
    });
    assert.deepEqual(visibleViolations, []);
    if (kind === "현황") {
      assert(data.bottom > 0 && data.recentTop >= data.bottom, "trend must precede recent events");
      assert.equal(data.chartAndText.length,5);
      assert(data.chartAndText.every(delta=>delta!==null && delta>=0));
      assert.equal(data.tableTitleWeight,"400");
      if (size.name==="1920_125") assert(data.bottom<=data.viewport,`trend bottom ${data.bottom} > ${data.viewport}`);
      const networkLink = root.getByRole("link", {name:"네트워크 정책 차단 내역 →"});
      assert.equal(await networkLink.count(),1);
      assert(new URL(await networkLink.getAttribute("href"), "https://example.test").searchParams.get("section") === "network");
    }
    report.inspections.push({kind,scheme,size:size.name,role,...data});
  }
  try {
    report.isolation.updateResults=await compare("/update/results","main");
    report.isolation.updateExecute=await compare("/update/execute","main");
    report.isolation.updateSidebar=await compare("/update/results","aside");
    report.isolation.inputSidebar=await compare("/environments","aside");
    report.isolation.header=await compare("/dashboard","header");
    report.isolation.login=await compare("/dashboard",'form[aria-label="로그인"]',"anonymous");
    for (const [name,route,role] of [
      ["업데이트_실행","/update/execute"], ["업데이트_결과","/update/results"],
      ["정책_목록","/policies"], ["환경_목록","/environments"],
      ["정책_입력","/policies/new","approver"], ["환경_입력","/environments/new","approver"],
    ]) await shellPair(name,route,role);
    const {page: navigation, ctx: navContext} = await view(1, "/dashboard");
    try {
      const warning = navigation.getByRole("alert").filter({hasText:"관측 불가"});
      await warning.waitFor();
      assert.equal(await warning.locator('svg[aria-hidden="true"]').count(),1);
      assert.equal(await warning.evaluate(node => getComputedStyle(node).backgroundColor),"rgba(0, 0, 0, 0)");
      assert.equal(await navigation.getByRole("status").filter({hasText:"예시 화면"}).locator("svg").count(),0);
      const sidebar = navigation.locator("aside nav");
      const menuLabels = ["현황", "요청", "수집 상태", "재검증 요청", "프로세스·파일 이벤트 (Tetragon)"];
      for (const label of menuLabels) assert.equal(await sidebar.getByRole("link", {name:label, exact:true}).count(), 1);
      assert.equal(await sidebar.getByRole("link", {name:"현황",exact:true}).getAttribute("aria-current"), "page");
      const currentLink = sidebar.getByRole("link", {name:"현황",exact:true});
      assert.deepEqual(await currentLink.evaluate(el => {
        const style = getComputedStyle(el);
        return [style.borderLeftWidth, style.boxShadow];
      }), ["0px", "none"]);
      assert.equal(await navigation.locator("header").getByText(/확인 필요|재검증 대기/).count(), 0);
      const attention = navigation.locator("main summary").getByText("확인 필요 2건");
      await attention.click();
      for (const [label, route, linkName, screenshot] of [
        ["수집기 이상 1개", "/runtime/observe/collectors", "수집기 이상 1개", "viewer_수집상태_1440_light.png"],
        ["재검증 대기 2건", "/runtime/revalidation", "재검증 대기 2건", "viewer_재검증요청_1440_light.png"],
      ]) {
        const link = navigation.locator("main").getByRole("link", {name:linkName, exact:true});
        assert.equal(await link.getAttribute("href"), route);
        await link.click();
        const counted = navigation.locator(label.startsWith("재검증") ? "main p" : "main strong").filter({hasText:label});
        await counted.waitFor();
        assert.equal((await counted.textContent()).trim(),label);
        if (route.includes("collectors")) {
          const tableSection = navigation.getByRole("region",{name:"수집기 목록"});
          assert.equal(await tableSection.evaluate(node => getComputedStyle(node).borderTopWidth),"0px");
          assert.equal(await tableSection.getByRole("table").count(),1);
          const auditNotice = navigation.locator("main p").getByText("지원하지 않는 경로의 접근 감사 · 서버 감사 연결이 설정되지 않았습니다.",{exact:true});
          await auditNotice.waitFor();
          assert.equal(await auditNotice.locator("xpath=ancestor::article").count(),0);
        }
        await navigation.screenshot({path:path.join(out,screenshot),animations:"disabled",scale:"device"});
        report.captures.push(screenshot);
        await navigation.goBack({waitUntil:"networkidle"});
        const group = navigation.locator("main details").filter({hasText:"확인 필요 2건"}).first();
        if (await group.getAttribute("open") === null) await attention.click();
      }
      report.runtimeNavigation = {plainLabels:true, activeOverview:true, headerCounts:false, attentionItems:2, collectorIssues:1, openRevalidation:2};
    } finally { await navContext.close(); }
    const headingBaselines = new Map();
    for (const size of sizes) for (const scheme of ["light","dark"]) for (const role of ["viewer","evidence_exporter"]) {
      for (const [kind,route] of [["현황","/dashboard"],["사건로그","/runtime/events"]]) {
        const {page,ctx}=await view(1,route,{size,scheme,role});
        try {
          const root=page.locator(".runtime-mantine");
          await root.getByRole("table",{name:kind==="현황"?"최근 중요 사건":"사건 목록"}).waitFor();
          await inspect(page,kind,scheme,size,role);
          const measure = await headingLeft(page);
          const key = [size.name,scheme,role].join("/");
          if (kind==="현황") headingBaselines.set(key,measure.x);
          const baselineX=headingBaselines.get(key);
          const delta=Math.abs(baselineX-measure.x);
          assert(delta<=1,JSON.stringify({kind,scheme,role,baselineX,...measure}));
          report.baselineChecks.push({route,scheme,role,size:size.name,baselineX,delta,...measure});
          const capture = async (name) => {
            const filename=`${role}_${name}_${size.name}_${scheme}.png`;
            await page.screenshot({path:path.join(out,filename),animations:"disabled",scale:"device"});
            report.captures.push(filename);
          };
          await capture(kind);
          if (kind==="사건로그") {
            await root.getByText("프로세스 실행 탐지",{exact:true}).first().click();
            const drawer = root.getByRole("region",{name:"사건 판정"});
            await drawer.waitFor();
            const hasDetails = role==="evidence_exporter";
            assert.equal(await root.getByRole("tab",{name:"원본"}).count(),Number(hasDetails));
            assert.equal(await root.getByRole("tab",{name:"연결"}).count(),Number(hasDetails));
            assert.equal(await drawer.getByRole("link",{name:requestId}).count(),Number(hasDetails));
            await capture("사건상세");
          }
        } finally { await ctx.close(); }
      }
    }
    const runtimePages = [
      ["요청", "/runtime/requests"], ["차단", "/runtime/blocked?section=network"], ["탐지알림", "/runtime/alerts"],
      ["수집상태", "/runtime/observe/collectors"], ["Hubble", "/runtime/observe/hubble"],
      ["Tetragon", "/runtime/observe/tetragon"], ["엔진단계", "/runtime/observe/phases"],
      ["대상엔진", "/runtime/target"], ["적용정책", "/runtime/policy"], ["점검범위", "/runtime/observe/checks"],
      ["Cilium정책", "/runtime/enforce/cilium"], ["Tetragon정책", "/runtime/enforce/tetragon"],
      ["LAB", "/runtime/enforce/lab"], ["운영요청", "/runtime/operations"],
      ["재검증요청", "/runtime/revalidation"], ["설정", "/runtime/settings"],
    ];
    report.statusPages = [];
    for (const scheme of ["light","dark"]) for (const role of ["viewer","evidence_exporter"]) {
      for (let i=0; i<runtimePages.length; i+=4) {
        const batch = runtimePages.slice(i,i+4);
        await Promise.all(batch.map(async ([name,route]) => {
          const size = sizes[0];
          const {page,ctx}=await view(1,route,{scheme,role,size});
          try {
            const main = page.locator("main");
            await main.waitFor().catch(error => { throw new Error(route + ": " + error.message); });
            const measure = await headingLeft(page);
            const baselineX=headingBaselines.get([size.name,scheme,role].join("/"));
            const delta=Math.abs(baselineX-measure.x);
            assert(delta<=1,JSON.stringify({route,scheme,role,baselineX,...measure}));
            report.baselineChecks.push({route,scheme,role,size:size.name,baselineX,delta,...measure});
            const info = await main.evaluate(el => {
              const statuses = [...el.querySelectorAll("[data-indicator]")];
              const filled = statuses.filter(item => {
                const style = getComputedStyle(item);
                return style.backgroundColor!=="rgba(0, 0, 0, 0)" || style.borderTopWidth!=="0px";
              }).length;
              const palette = document.createElement("span");
              palette.style.backgroundColor = "var(--surface-2)";
              el.append(palette);
              const neutral = getComputedStyle(palette).backgroundColor;
              palette.remove();
              const sources = [...el.querySelectorAll("[data-runtime-source]")];
              const tinted = sources.filter(item => getComputedStyle(item).backgroundColor!==neutral).length;
              const example = [...document.querySelectorAll('[role="status"]')].find(node => node.textContent.includes("예시 화면"));
              const banner = example ? getComputedStyle(example).backgroundColor : null;
              const noticeProbe=document.createElement("span");
              noticeProbe.style.backgroundColor="var(--surface)";
              el.append(noticeProbe);
              const neutralNotice=getComputedStyle(noticeProbe).backgroundColor;
              noticeProbe.remove();
              return { statuses:statuses.length, sources:sources.length, filled, tinted, neutralBanner:banner===neutralNotice };
            });
            assert.equal(info.filled+info.tinted,0,route);
            assert.equal(info.neutralBanner,true,route);
            const filename=`${role}_${name}_1440_${scheme}.png`;
            await page.screenshot({path:path.join(out,filename),animations:"disabled",scale:"device"});
            if (!report.captures.includes(filename)) report.captures.push(filename);
            report.statusPages.push({name,route,scheme,role,...info});
          } finally { await ctx.close(); }
        }));
      }
    }
    const wide=sizes[1];
    const wideBaseline=headingBaselines.get([wide.name,"light","viewer"].join("/"));
    for (let i=0; i<runtimePages.length; i+=4) {
      await Promise.all(runtimePages.slice(i,i+4).map(async ([,route]) => {
        const {page,ctx}=await view(1,route,{size:wide});
        try {
          const measure=await headingLeft(page);
          const delta=Math.abs(wideBaseline-measure.x);
          assert(delta<=1,JSON.stringify({route,wideBaseline,...measure}));
          report.baselineChecks.push({route,scheme:"light",role:"viewer",size:wide.name,baselineX:wideBaseline,delta,...measure});
        } finally { await ctx.close(); }
      }));
    }
    assert.equal(report.outsideRequests.length,0);
    assert.equal(report.errors.length,0);
  } finally {
    fs.writeFileSync(path.join(out,"브라우저_검사.json"),JSON.stringify(report,null,2)+"\n");
    await browser.close();
    for (const server of servers) server.close();
  }
})().catch(error=>{console.error(error);process.exitCode=1});

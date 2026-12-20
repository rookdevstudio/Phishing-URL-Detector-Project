// Optional Node 18+ smoke test. Uses the real local API with in-memory UI elements.
const fs = require("node:fs");
const assert = require("node:assert/strict");
const {spawn} = require("node:child_process");
const path = require("node:path");
const root = path.resolve(__dirname, "..");
const child = spawn(process.env.PYTHON || "python", ["app.py","--offline","--no-browser"], {cwd:root});
const nodes = {};
const html = fs.readFileSync(path.join(root,"web/index.html"),"utf8");
function find(key){
  if(key.startsWith("#") && !["#export","#metrics-export","#rows .table"].includes(key)) {
    assert(html.includes('id="'+key.slice(1)+'"'),"Missing control "+key);
  }
  return nodes[key] ||= {hidden:false, replaceChildren(){this.innerHTML="";},
    classList:{toggle(){}},insertAdjacentHTML(where,content){this.innerHTML+=content;}};
}
global.document={querySelector:find,querySelectorAll:()=>[]};
global.window={print(){}};
let timer = setTimeout(()=>{child.kill();process.exit(1);},15000);
child.stderr.pipe(process.stderr);
child.stdout.once("data",async buf=>{
  try{
    const address = buf.toString().match(/http:\/\/127\.0\.0\.1:\d+/)[0];
    const request = global.fetch;
    global.fetch = (route,options)=>request(address+route,options);
    const schedule = global.setTimeout;
    global.setTimeout = (callback,ms,...args) => {
      const handle = schedule(callback,ms,...args);
      if (ms >= 60000) handle.unref();
      return handle;
    };
    global.PhishingUrlDetectorProjectTools = require("../web/tools.js");
    require("../web/app.js");
    const wait = ms=>new Promise(resolve=>setTimeout(resolve,ms));
    for (let i=0;i<100 && (!find("#analysis").innerHTML || !find("#report-body").innerHTML);i++) await wait(30);
    assert.match(find("#analysis").innerHTML,/Decision tree/);
    assert.match(find("#analysis").innerHTML,/21 model features/);
    assert.match(find("#analysis").innerHTML,/[\u0b80-\u0bff]/);
    assert.match(find("#report-body").innerHTML,/UCI PhiUSIIL/);
    assert.match(find("#report-body").innerHTML,/Offline results/);
    assert.equal(find("#feed-label").textContent,"Local only");
    assert.equal(find("#refresh").hidden,true);
    const submit = {preventDefault(){}};
    find("#url").value = "http://example.org@192.0.2.10/verify/login";
    find("#scanner").onsubmit(submit);
    for(let i=0;i<100 && !find("#analysis").innerHTML;i++) await wait(20);
    assert.match(find("#analysis").innerHTML,/Likely phishing/);
    find("#batch-urls").value="https://www.example.org\ninvalid\nhttp://www.example.org";
    await find("#batch-form").onsubmit(submit);
    assert.match(find("#rows").innerHTML,/1 to review/);
    assert.match(find("#rows").innerHTML,/1 invalid/);
    find("#filter").value="Invalid";
    find("#filter").onchange();
    assert.match(find("#summary").textContent,/1 of 3/);
    find("#batch-urls").value="";
    find("#batch-urls").focus=()=>{};
    find("#message-content").hidden=false;
    find("#message-content").setAttribute=()=>{};
    find("#message-toggle").setAttribute=()=>{};
    find("#message-example").onclick();
    find("#extract").onclick();
    assert.equal(find("#batch-urls").value.split("\n").length,2);
    assert.equal(find("#message").value,"");
    console.log("PASS: application startup, offline feed, real model, Tamil, report, single and batch output");
    process.exitCode=0;
  }catch(e){console.error(e);process.exitCode=1;}
  finally { clearTimeout(timer);child.kill(); }
});

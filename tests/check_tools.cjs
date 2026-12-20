const assert = require("node:assert/strict");
const {sync,extract} = require("../web/tools.js");
async function check() {
  assert.deepEqual(extract("hi (https://www.example.org/a(b)). www.example.org. www.example.org."), ["https://www.example.org/a(b)","www.example.org"]);
  assert.deepEqual(extract("name@www.example.org or unsupported text"), []);
  assert.throws(()=>extract(Array.from({length:101},(_,n)=>"https://example.org/"+n).join(" ")));
  const calls=[];
  const result=await sync(async(url, options)=>{
    calls.push(url);
    if(calls.length===1){
      assert.equal(options.credentials,"omit");
      assert.equal(options.referrerPolicy,"no-referrer");
      assert.equal(options.redirect,"error");
      assert.equal(options.body,undefined);
      return new Response("demo");
    }
    assert.equal(new TextDecoder().decode(options.body),"demo");
    return new Response('{"count":1000}');
  });
  assert.deepEqual(calls,["https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt","/mirror"]);
  assert.equal(result.count,1000);
  await assert.rejects(sync(async()=>new Response("",{status:503})));
  console.log("PASS: message extraction, limit, mirror selection, privacy options and failure handling");
}
check().catch(e=>{console.error(e);process.exitCode=1;});

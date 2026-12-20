"use strict";
// Shared between the browser and the dependency-free Node regression tests.
const PhishingUrlDetectorProjectTools = (() => {
  const mirror = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt";
  async function sync(request = fetch) {
    const ctl = new AbortController();
    const timer = setTimeout(()=>ctl.abort(),18000);
    try {
      const response = await request(mirror,{
        credentials:"omit",redirect:"error",cache:"no-store",referrerPolicy:"no-referrer",signal:ctl.signal
      });
      if (!response.ok || Number(response.headers.get("content-length")) > 12000000)
        throw Error("Cannot retrieve the mirror.");
      const bytes = await response.arrayBuffer();
      if (bytes.byteLength > 12000000 || !bytes.byteLength) throw Error("Invalid list size.");
      const receipt = await request("/mirror",{
        method:"POST",headers:{"Content-Type":"application/octet-stream"},body:bytes,signal:ctl.signal
      });
      if (!receipt.ok) throw Error("List validation failed.");
      return receipt.json();
    } finally { clearTimeout(timer); }
  }

  function extract(text) {
    const links = new Set();
    // Match explicit web addresses only. Never render an extracted string as a link.
    for(const match of text.matchAll(/(?:^|[^\p{L}\p{N}_@.])((?:https?:\/\/|www\.)[^\s<>"“”‘’]+)/giu)) {
      let token = match[1].replace(/[.,!?;:'…။।]+$/u,"");
      for(const [open,close] of [["(",")"],["[","]"],["{","}"]]){
        let extra=token.split(close).length-token.split(open).length;
        while(extra-- > 0 && token.endsWith(close)) token=token.slice(0,-1);
      }
      if(token)links.add(token);
      if(links.size>100)throw Error("More than 100 unique links. Split the message and try again.");
    }
    return Array.from(links);
  }
  return {sync,extract};
})();
if(typeof module!=="undefined")module.exports=PhishingUrlDetectorProjectTools;

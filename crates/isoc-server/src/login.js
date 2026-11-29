"use strict";
const status = document.getElementById("status");
const site = document.getElementById("website");
const form = document.getElementById("fields");
const cancel = document.getElementById("cancel");
let busy = false;
async function post(path, body) {
  const r = await fetch(path, {method:"POST", credentials:"same-origin", headers:{"Content-Type":"application/json"}, body:JSON.stringify(body)});
  if (!r.ok) throw new Error("Unable to continue. Request a new link in your AI connection.");
  return await r.json();
}
function render(data) {
  form.replaceChildren();
  site.textContent = data.website || "No destination available";
  status.dataset.state = data.status;
  form.hidden = data.status !== "in_progress";
  cancel.hidden = form.hidden;
  if (data.status === "authenticated") {status.textContent = "✓ Sign-in complete. You can close this tab, return to your AI chat and ask your question again."; return;}
  if (data.status === "cancelled") {status.textContent = "Sign-in cancelled."; return;}
  status.textContent = "Complete the sign-in for the destination website above.";
  for (const field of data.fields || []) {
    const label = document.createElement("label");
    label.textContent = field.label;
    const input = document.createElement("input");
    input.name = field.name;
    input.type = ["email","password","number","tel","text"].includes(field.kind) ? field.kind : "text";
    input.required = true; input.maxLength = 1024;
    label.append(input); form.append(label);
  }
  const submit = document.createElement("button");
  submit.type="submit"; submit.textContent="Continue";form.append(submit);
}
async function run(action) {
  if (busy) return;
  busy=true;form.querySelectorAll("button").forEach(b=>b.disabled=true);cancel.disabled=true;
  try {render(await action());}
  catch (_) {status.dataset.state="error";site.textContent="No active sign-in request";status.textContent="Unable to continue. Request a new sign-in link in your AI chat.";form.replaceChildren();form.hidden=true;cancel.hidden=true;}
  finally {busy=false;cancel.disabled=false;}
}
form.addEventListener("submit",e=>{e.preventDefault();const values=Object.fromEntries(new FormData(form));form.querySelectorAll("input").forEach(i=>i.value="");run(()=>post("/handoff/action",{action:"submit",values}));});
cancel.addEventListener("click",()=>run(()=>post("/handoff/action",{action:"cancel"})));
run(async()=>{
  const grant=location.hash.slice(1);
  if(grant){
    const data=await post("/handoff/redeem",{grant});
    history.replaceState(null,"",location.pathname);
    return data;
  }
  return await post("/handoff/action",{action:"view"});
});

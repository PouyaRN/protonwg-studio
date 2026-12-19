/* Use one floating list for the desktop inspector, sheets and result sort.
   The underlying selects still own values, validation and change events. */
"use strict";

const studioControls = (() => {
  const triggers = new Map();
  const menu = document.createElement("div");
  menu.id = "choiceList";
  menu.setAttribute("role", "listbox");
  let active = null;
  let index = 0;
  let search = "";
  let searchTimer;

  function icon(name) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    const use = document.createElementNS(svg.namespaceURI, "use");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    use.setAttribute("href", "#ic-" + name);
    svg.append(use);
    return svg;
  }

  function close() {
    if (!active) return;
    const button = triggers.get(active);
    button.setAttribute("aria-expanded", "false");
    button.removeAttribute("aria-controls");
    button.removeAttribute("aria-activedescendant");
    menu.remove();
    active = null;
    search = "";
    clearTimeout(searchTimer);
  }

  function sync(select) {
    const button = triggers.get(select);
    button.firstChild.textContent = select.selectedOptions[0]?.label || "—";
    button.disabled = select.disabled;
    if (active === select && (select.disabled || menu.children.length !== select.length)) close();
  }

  function highlight(next, reveal = true) {
    menu.children[index]?.classList.remove("highlight");
    index = next;
    const item = menu.children[index];
    item.classList.add("highlight");
    triggers.get(active).setAttribute("aria-activedescendant", item.id);
    if (!reveal) return;
    const top = item.offsetTop - 4;
    const bottom = item.offsetTop + item.offsetHeight + 4;
    if (top < menu.scrollTop) menu.scrollTop = top;
    else if (bottom > menu.scrollTop + menu.clientHeight) menu.scrollTop = bottom - menu.clientHeight;
  }

  function commit() {
    const select = active;
    const changed = select.selectedIndex !== index;
    select.selectedIndex = index;
    close();
    if (changed) {
      select.dispatchEvent(new Event("input", {bubbles:true}));
      select.dispatchEvent(new Event("change", {bubbles:true}));
    }
  }

  function open(select) {
    close();
    if (select.disabled || !select.length) return;
    active = select;
    const button = triggers.get(select);
    button.focus({preventScroll:true});
    button.setAttribute("aria-expanded", "true");
    button.setAttribute("aria-controls", menu.id);
    menu.setAttribute("aria-label", button.getAttribute("aria-label"));
    menu.replaceChildren(...Array.from(select.options, (option, i) => {
      const item = document.createElement("div");
      item.id = "choice-" + i;
      item.setAttribute("role", "option");
      item.setAttribute("aria-selected", String(option.selected));
      item.textContent = option.label;
      if (option.selected) item.append(icon("check"));
      item.onpointermove = () => highlight(i, false);
      item.onclick = () => { highlight(i, false); commit(); };
      return item;
    }));
    // The list has to be inside the active modal's top layer but outside its scroll area.
    (button.closest("dialog") || document.body).append(menu);
    const box = button.getBoundingClientRect();
    const below = innerHeight - box.bottom - 14;
    const above = box.top - 14;
    const up = below < Math.min(264, menu.scrollHeight + 2) && above > below;
    const width = Math.min(innerWidth - 16, Math.max(box.width, 168));
    menu.classList.toggle("above", up);
    Object.assign(menu.style, {
      left: Math.max(8, Math.min(box.left, innerWidth - width - 8)) + "px",
      width: width + "px", maxHeight: Math.min(264, up ? above : below) + "px",
      top: up ? "auto" : box.bottom + 6 + "px",
      bottom: up ? innerHeight - box.top + 6 + "px" : "auto",
    });
    highlight(Math.max(0, select.selectedIndex));
  }

  function keyboard(event, select) {
    const key = event.key;
    if (key === "Tab") { close(); return; }
    if (event.ctrlKey || event.metaKey) return;
    if (key === "Escape" && active) close();
    else if (key === "Enter" || key === " ") {
      if (active) commit();
      else open(select);
    } else if (["ArrowUp","ArrowDown","Home","End"].includes(key)) {
      if (!active) open(select);
      if (!active) return;
      if (key === "Home") highlight(0);
      if (key === "End") highlight(select.length - 1);
      if (key === "ArrowUp") highlight(Math.max(0, index - 1));
      if (key === "ArrowDown") highlight(Math.min(select.length - 1, index + 1));
    } else if (key.length === 1 && !event.altKey) {
      if (!active) open(select);
      clearTimeout(searchTimer);
      search += key.toLowerCase();
      searchTimer = setTimeout(() => { search = ""; }, 700);
      const i = Array.from(select.options).findIndex(o => o.label.toLowerCase().startsWith(search));
      if (i >= 0) highlight(i);
    } else return;
    event.preventDefault();
    event.stopPropagation();
  }

  for (const select of document.querySelectorAll("select")) {
    const label = select.labels[0];
    const button = document.createElement("button");
    button.type = "button";
    button.id = select.id + "Button";
    button.className = "choice";
    button.setAttribute("role", "combobox");
    button.setAttribute("aria-label", select.getAttribute("aria-label") || label.firstChild.textContent.trim());
    button.setAttribute("aria-haspopup", "listbox");
    button.setAttribute("aria-expanded", "false");
    button.append(document.createElement("span"), icon("chevron"));
    button.onclick = () => active === select ? close() : open(select);
    button.onkeydown = event => keyboard(event, select);
    button.onblur = close;
    select.hidden = true;
    select.after(button);
    if (label) label.htmlFor = button.id;
    triggers.set(select, button);
    select.addEventListener("change", () => sync(select));
    sync(select);
  }
  menu.onmousedown = event => event.preventDefault();
  document.addEventListener("pointerdown", event => {
    if (active && !menu.contains(event.target) && !triggers.get(active).contains(event.target)) close();
  }, true);
  document.addEventListener("scroll", event => {
    if (active && event.target.contains(triggers.get(active))) close();
  }, true);
  document.addEventListener("close", close, true);
  window.addEventListener("resize", close);
  window.addEventListener("blur", close);
  return {icon, sync, focus: field => (triggers.get(field) || field).focus()};
})();

// The browser version keeps its own frame. Never show inert title-bar buttons.
window.addEventListener("pywebviewready", () => {
  const bridge = window.pywebview;
  const api = bridge?.api;
  if (!api?.window_action && !bridge?.state) return;
  let sequence = 0;
  const send = (action, size) => {
    if (api?.window_action) {
      if (size) return api.resize_window(size.width, size.height, size.edge);
      return api.window_action(action);
    }
    // State updates carry a sequence so two consecutive clicks are distinct.
    bridge.state.studioWindow = {action, sequence:++sequence, ...size};
    if (size) return new Promise(resolve => requestAnimationFrame(resolve));
  };
  const drag = document.getElementById("dragRegion");
  const maximize = document.getElementById("windowMaximize");
  window.studioMaximized = maximized => {
    document.body.classList.toggle("maximized", maximized);
    drag.classList.toggle("pywebview-drag-region", !maximized);
    maximize.title = maximized ? "Restore" : "Maximize";
    maximize.setAttribute("aria-label", maximize.title);
  };
  window.studioMaximized(true);
  document.body.classList.add("desktop-app");
  const titlebar = document.getElementById("titlebar");
  titlebar.hidden = false;
  // Native modal dialogs make their siblings inert. Keep window controls reachable.
  const modalChanged = new MutationObserver(() => {
    const host = document.querySelector("dialog[open]") || document.body;
    if (host !== titlebar.parentElement) host.prepend(titlebar);
  });
  document.querySelectorAll("dialog").forEach(dialog => {
    modalChanged.observe(dialog, {attributeFilter:["open"]});
  });
  document.getElementById("windowClose").onclick = () => send("close");
  document.getElementById("windowMinimize").onclick = () => send("minimize");
  drag.ondblclick = maximize.onclick = () => send("toggle");
  send("state")?.then(window.studioMaximized);

  // A frameless native window needs its own edge and corner resize handles.
  for (const edge of ["n","ne","e","se","s","sw","w","nw"]) {
    const handle = document.createElement("div");
    handle.className = "window-edge";
    handle.dataset.edge = edge;
    handle.style.cursor = edge + "-resize";
    handle.onpointerdown = event => {
      if (event.button !== 0) return;
      event.preventDefault();
      handle.setPointerCapture(event.pointerId);
      const width = innerWidth, height = innerHeight;
      const x = edge.includes("w") ? -1 : edge.includes("e") ? 1 : 0;
      const y = edge.includes("n") ? -1 : edge.includes("s") ? 1 : 0;
      let pending, resizing = false;
      handle.onpointermove = async move => {
        pending = [width + (move.screenX - event.screenX) * x, height + (move.screenY - event.screenY) * y];
        if (resizing) return;
        resizing = true;
        try {
          while (pending) {
            const size = pending;
            pending = null;
            await send("resize", {width:size[0], height:size[1], edge});
          }
        } finally { resizing = false; }
      };
      handle.onlostpointercapture = () => { handle.onpointermove = null; };
    };
    document.body.append(handle);
  }
}, {once:true});

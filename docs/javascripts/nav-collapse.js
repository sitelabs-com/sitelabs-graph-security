/*
 * Copyright 2026 Sitelabs.com
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/* Collapsible sidebar sections for the MkDocs readthedocs theme.
 *
 * The theme draws each top-level nav section (Logging, Monitoring, ...) as a caption with all its
 * pages listed under it, always open; collapse_navigation does not reach them. This folds every
 * section except the one holding the current page, and makes each caption a toggle. Without
 * JavaScript the sidebar stays fully open, as before. Styles are in stylesheets/extra.css. */
document.addEventListener("DOMContentLoaded", function () {
  document.querySelectorAll(".wy-menu-vertical p.caption").forEach(function (caption) {
    var list = caption.nextElementSibling;
    if (!list || list.tagName !== "UL") return;

    var open = list.classList.contains("current");
    caption.classList.add("nav-toggle");
    caption.setAttribute("role", "button");
    caption.setAttribute("tabindex", "0");

    function show(isOpen) {
      list.hidden = !isOpen;
      caption.classList.toggle("nav-open", isOpen);
      caption.setAttribute("aria-expanded", String(isOpen));
    }
    show(open);

    caption.addEventListener("click", function () { show(list.hidden); });
    caption.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); show(list.hidden); }
    });
  });
});

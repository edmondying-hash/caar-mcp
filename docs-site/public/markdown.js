/**
 * Minimal Markdown renderer for the caar-mcp guide pages.
 * Supports exactly the subset used by the implementation guides: ATX headings,
 * fenced code blocks, tables, unordered/ordered lists, blockquotes, thematic
 * breaks, paragraphs, and inline code / bold / links. No external dependencies.
 */
(function () {
  "use strict";

  function escapeHtml(s) {
    return s
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function inline(s) {
    // Escape first, then re-allow the inline constructs we render.
    var out = escapeHtml(s);
    out = out.replace(/`([^`]+)`/g, function (_m, code) {
      return "<code>" + code + "</code>";
    });
    out = out.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    out = out.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, function (_m, text, href) {
      var safe = /^(https?:\/\/|\/|mailto:)/.test(href);
      return safe
        ? '<a href="' + href + '"' + (/^https?:/.test(href) ? ' rel="noopener"' : "") + ">" + text + "</a>"
        : text;
    });
    return out;
  }

  function renderTable(rows) {
    function cells(line) {
      var t = line.trim().replace(/^\|/, "").replace(/\|$/, "");
      return t.split("|").map(function (c) {
        return c.trim();
      });
    }
    function isSeparatorRow(line) {
      return cells(line).every(function (c) {
        return /^:?-+:?$/.test(c);
      });
    }
    var body = rows.filter(function (l) {
      return !isSeparatorRow(l);
    });
    var html = "<table><thead><tr>";
    var header = cells(body[0]);
    header.forEach(function (c) {
      html += "<th>" + inline(c) + "</th>";
    });
    html += "</tr></thead><tbody>";
    body.slice(1).forEach(function (row) {
      html += "<tr>";
      cells(row).forEach(function (c) {
        html += "<td>" + inline(c) + "</td>";
      });
      html += "</tr>";
    });
    html += "</tbody></table>";
    return html;
  }

  function render(markdown) {
    var lines = markdown.replace(/\r\n/g, "\n").split("\n");
    var html = [];
    var i = 0;
    var para = [];

    function flushPara() {
      if (para.length) {
        html.push("<p>" + inline(para.join(" ")) + "</p>");
        para = [];
      }
    }

    while (i < lines.length) {
      var line = lines[i];

      // Fenced code block
      var fence = line.match(/^```(\w*)\s*$/);
      if (fence) {
        flushPara();
        var lang = fence[1] || "";
        var buf = [];
        i++;
        while (i < lines.length && !/^```\s*$/.test(lines[i])) {
          buf.push(lines[i]);
          i++;
        }
        i++; // closing fence
        html.push(
          '<pre><code' + (lang ? ' class="language-' + escapeHtml(lang) + '"' : "") + ">" +
            escapeHtml(buf.join("\n")) + "</code></pre>"
        );
        continue;
      }

      // Table (line with pipes followed by an alignment row)
      if (/^\s*\|.*\|\s*$/.test(line) && i + 1 < lines.length && /^\s*\|?[\s:|-]+\|[\s:|-]*$/.test(lines[i + 1])) {
        flushPara();
        var rows = [];
        while (i < lines.length && /^\s*\|.*\|?\s*$/.test(lines[i]) && lines[i].trim() !== "") {
          rows.push(lines[i]);
          i++;
        }
        html.push(renderTable(rows));
        continue;
      }

      // Heading
      var h = line.match(/^(#{1,6})\s+(.*)$/);
      if (h) {
        flushPara();
        var level = h[1].length;
        html.push("<h" + level + ">" + inline(h[2]) + "</h" + level + ">");
        i++;
        continue;
      }

      // Thematic break
      if (/^\s*(-{3,}|\*{3,})\s*$/.test(line)) {
        flushPara();
        html.push("<hr>");
        i++;
        continue;
      }

      // Blockquote
      if (/^\s*>\s?/.test(line)) {
        flushPara();
        var quote = [];
        while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
          quote.push(lines[i].replace(/^\s*>\s?/, ""));
          i++;
        }
        html.push("<blockquote><p>" + inline(quote.join(" ")) + "</p></blockquote>");
        continue;
      }

      // Unordered list
      if (/^\s*[-*]\s+/.test(line)) {
        flushPara();
        html.push("<ul>");
        while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
          html.push("<li>" + inline(lines[i].replace(/^\s*[-*]\s+/, "")) + "</li>");
          i++;
        }
        html.push("</ul>");
        continue;
      }

      // Ordered list
      if (/^\s*\d+\.\s+/.test(line)) {
        flushPara();
        html.push("<ol>");
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
          html.push("<li>" + inline(lines[i].replace(/^\s*\d+\.\s+/, "")) + "</li>");
          i++;
        }
        html.push("</ol>");
        continue;
      }

      // Blank line
      if (line.trim() === "") {
        flushPara();
        i++;
        continue;
      }

      para.push(line.trim());
      i++;
    }
    flushPara();
    return html.join("\n");
  }

  window.caarRenderMarkdown = render;
})();
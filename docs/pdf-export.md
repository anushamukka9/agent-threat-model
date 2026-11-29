# PDF export

A finished threat model often has to leave the repo: attached to
a review, filed with a design doc, sent to someone who will never
open a terminal. The PDF export is built for that moment. It is
print-first on purpose: there is no PDF library in this project,
no rendering service, and no network call. The PDF comes from
the print dialog of a browser, over a print-friendly page whose
content matches the markdown export section for section.

## From the canvas

1. Build the model in the [canvas](canvas.md), or load one of
   the examples.
2. Use **Print / save as PDF** next to the markdown export
   buttons.
3. In the print dialog, choose **Save as PDF** as the
   destination.

What prints is a dedicated print document, not a screenshot of
the app. The questionnaire, buttons, and scorecard bars stay on
screen. The printed page carries the same content as the
markdown export: the title, the summary line, the scorecard
table with the overall row, the threats table, then one section
per threat with its severity and STRIDE line, description,
evidence, mitigations, and companion tools. A clean spec prints
the no-threats line instead. An imported model prints the model
that was imported, same as it renders.

The print stylesheet keeps it plain: black on white, bordered
tables, page margins set in the page itself, and a rule that
tries to keep each threat section on one page.

## From Python and the CLI

The same print-friendly page is available without the canvas:

```python
page = model.to_html()
```

```bash
agent-threat-model analyze spec.json --format html > report.html
agent-threat-model import model.json --format html > report.html
```

`to_html()` returns one standalone HTML file with the stylesheet
embedded. Open it in any browser and print it the same way.
Every value that came from the spec is HTML-escaped, so a tool
name or agent name with angle brackets in it prints as text, not
as markup.

## Honest limitations

- **The browser makes the PDF.** Pagination, fonts, and headers
  or footers the browser adds are the browser's choices, not
  this tool's. Two browsers can paginate the same report
  slightly differently. The content is identical; the page
  breaks are not guaranteed to be.
- **Keep a threat on one page is a request, not a promise.**
  The stylesheet asks the browser not to split a threat section
  across pages. A threat longer than a full page still splits,
  because it has to.
- **The canvas print view is pinned by tests on its structure,
  not by rendering a PDF in CI.** The Python `to_html()` output
  is tested for content parity with the markdown export. Nobody
  in this project renders an actual PDF in the test suite, so a
  browser print quirk would not be caught here.
- **It is the markdown content, not the screen content.** The
  on-screen scorecard shows every check as pass or fail. The
  printed report, like the markdown, shows the scorecard table
  only. If you need the check-by-check view in a document,
  that export does not exist yet.

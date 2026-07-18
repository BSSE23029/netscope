# GUI spec (Wails)

> **Status: TBD — to be supplied by the maintainer.**
>
> This is the placeholder for the UI description. Fill in the sections below; the engine and
> the [JSONL schema](jsonl-schema.md) are already stable, so the GUI is purely a reader.

## Layout

_(flow table columns, detail tabs, toolbar — describe or sketch here)_

## Interactions

_(row select, filter/search, replay, download, live vs history)_

## Data source

Live: `runtime.EventsEmit(ctx, "exchange", ex)` from the capture callback.
History: tail `logs/YYYYMMDD.jsonl`.
Row model: the [JSONL schema](jsonl-schema.md) — key rows on `id`, HTTP overlay when `proto`
starts with `HTTP`, expand `reqLayers`/`respLayers`/`findings` in the detail pane.

## Notes

_(anything engine-side the GUI needs that isn't in the schema yet — add it here so it's
captured before implementation)_

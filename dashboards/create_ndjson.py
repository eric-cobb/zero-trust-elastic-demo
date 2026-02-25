#!/usr/bin/env python3
"""Generates zero_trust_dashboards.ndjson — importable Kibana 8 saved objects.

Run this from the project root:
    python dashboards/create_ndjson.py

Output: dashboards/zero_trust_dashboards.ndjson
"""

from __future__ import annotations

import json
import os
from typing import Any

OUT_PATH = os.path.join(os.path.dirname(__file__), "zero_trust_dashboards.ndjson")
TS = "2024-01-01T00:00:00.000Z"
VERSION = "WzAsMV0="

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _obj(type_: str, id_: str, attributes: dict, references: list) -> dict:
    return {
        "type": type_,
        "id": id_,
        "namespaces": ["default"],
        "attributes": attributes,
        "references": references,
        "managed": False,
        "coreMigrationVersion": "8.8.0",
        "typeMigrationVersion": "8.0.0" if type_ == "index-pattern" else "8.9.0",
        "updated_at": TS,
        "created_at": TS,
        "version": VERSION,
    }


def _dv(id_: str, pattern: str) -> dict:
    """Data view (index-pattern) saved object."""
    return _obj(
        "index-pattern",
        id_,
        {
            "name": pattern,
            "title": pattern,
            "timeFieldName": "@timestamp",
            "fields": "[]",
            "sourceFilters": "[]",
            "fieldFormatMap": "{}",
            "runtimeFieldMap": "{}",
            "typeMeta": "{}",
            "type": "",
        },
        [],
    )


# ── Lens state builders ──────────────────────────────────────────────────────

def _timeline_state(dv_id: str, kql: str = "", split_field: str | None = None) -> tuple[dict, list]:
    """lnsXY bar_stacked timeline. Returns (state, references)."""
    columns: dict[str, Any] = {
        "col-date": {
            "label": "@timestamp",
            "dataType": "date",
            "operationType": "date_histogram",
            "sourceField": "@timestamp",
            "isBucketed": True,
            "scale": "interval",
            "params": {"interval": "auto", "includeEmptyRows": True, "dropPartials": False},
        },
        "col-count": {
            "label": "Events",
            "dataType": "number",
            "operationType": "count",
            "isBucketed": False,
            "scale": "ratio",
            "sourceField": "___records___",
        },
    }
    col_order = ["col-date"]

    layer: dict[str, Any] = {
        "layerId": "layer1",
        "accessors": ["col-count"],
        "position": "top",
        "seriesType": "bar_stacked",
        "showGridlines": False,
        "layerType": "data",
        "xAccessor": "col-date",
    }

    if split_field:
        columns["col-split"] = {
            "label": f"Top values of {split_field}",
            "dataType": "string",
            "operationType": "terms",
            "sourceField": split_field,
            "isBucketed": True,
            "scale": "ordinal",
            "params": {
                "size": 5,
                "orderBy": {"type": "column", "columnId": "col-count"},
                "orderDirection": "desc",
                "otherBucket": True,
                "missingBucket": False,
                "parentFormat": {"id": "terms"},
                "include": [], "exclude": [],
                "includeIsRegex": False, "excludeIsRegex": False,
            },
        }
        col_order = ["col-date", "col-split"]
        layer["splitAccessor"] = "col-split"

    col_order.append("col-count")

    state = {
        "datasourceStates": {
            "formBased": {
                "currentIndexPatternId": dv_id,
                "layers": {
                    "layer1": {
                        "columns": columns,
                        "columnOrder": col_order,
                        "incompleteColumns": {},
                        "sampling": 1,
                    }
                }
            }
        },
        "visualization": {
            "legend": {"isVisible": True, "position": "right"},
            "valueLabels": "hide",
            "fittingFunction": "None",
            "axisTitlesVisibilitySettings": {"x": False, "yLeft": True, "yRight": True},
            "tickLabelsVisibilitySettings": {"x": True, "yLeft": True, "yRight": True},
            "labelsOrientation": {"x": 0, "yLeft": 0, "yRight": 0},
            "gridlinesVisibilitySettings": {"x": False, "yLeft": True, "yRight": True},
            "preferredSeriesType": "bar_stacked",
            "layers": [layer],
        },
        "query": {"language": "kuery", "query": kql},
        "filters": [],
    }
    refs = [{"type": "index-pattern", "id": dv_id, "name": "indexpattern-datasource-layer-layer1"}]
    return state, refs


def _metric_state(dv_id: str, label: str, kql_filter: str = "", color: str = "#6092C0") -> tuple[dict, list]:
    """lnsMetric single-number KPI."""
    col: dict[str, Any] = {
        "label": label,
        "dataType": "number",
        "operationType": "count",
        "isBucketed": False,
        "scale": "ratio",
        "sourceField": "___records___",
    }
    if kql_filter:
        col["filter"] = {"query": kql_filter, "language": "kuery"}

    state = {
        "datasourceStates": {
            "formBased": {
                "currentIndexPatternId": dv_id,
                "layers": {
                    "layer1": {
                        "columns": {"col-metric": col},
                        "columnOrder": ["col-metric"],
                        "incompleteColumns": {},
                        "sampling": 1,
                    }
                }
            }
        },
        "visualization": {
            "layerId": "layer1",
            "layerType": "data",
            "metricAccessor": "col-metric",
            "color": color,
        },
        "query": {"language": "kuery", "query": ""},
        "filters": [],
    }
    refs = [{"type": "index-pattern", "id": dv_id, "name": "indexpattern-datasource-layer-layer1"}]
    return state, refs


def _avg_metric_state(dv_id: str, label: str, field: str, color: str = "#6092C0") -> tuple[dict, list]:
    """lnsMetric average of a numeric field."""
    col: dict[str, Any] = {
        "label": label,
        "dataType": "number",
        "operationType": "average",
        "isBucketed": False,
        "scale": "ratio",
        "sourceField": field,
    }

    state = {
        "datasourceStates": {
            "formBased": {
                "currentIndexPatternId": dv_id,
                "layers": {
                    "layer1": {
                        "columns": {"col-metric": col},
                        "columnOrder": ["col-metric"],
                        "incompleteColumns": {},
                        "sampling": 1,
                    }
                }
            }
        },
        "visualization": {
            "layerId": "layer1",
            "layerType": "data",
            "metricAccessor": "col-metric",
            "color": color,
        },
        "query": {"language": "kuery", "query": ""},
        "filters": [],
    }
    refs = [{"type": "index-pattern", "id": dv_id, "name": "indexpattern-datasource-layer-layer1"}]
    return state, refs


def _bar_terms_state(dv_id: str, field: str, label: str, kql: str = "") -> tuple[dict, list]:
    """lnsXY horizontal bar — top N values of a keyword field."""
    state = {
        "datasourceStates": {
            "formBased": {
                "currentIndexPatternId": dv_id,
                "layers": {
                    "layer1": {
                        "columns": {
                            "col-terms": {
                                "label": label,
                                "dataType": "string",
                                "operationType": "terms",
                                "sourceField": field,
                                "isBucketed": True,
                                "scale": "ordinal",
                                "params": {
                                    "size": 10,
                                    "orderBy": {"type": "column", "columnId": "col-count"},
                                    "orderDirection": "desc",
                                    "otherBucket": True,
                                    "missingBucket": False,
                                    "parentFormat": {"id": "terms"},
                                    "include": [], "exclude": [],
                                    "includeIsRegex": False, "excludeIsRegex": False,
                                },
                            },
                            "col-count": {
                                "label": "Events",
                                "dataType": "number",
                                "operationType": "count",
                                "isBucketed": False,
                                "scale": "ratio",
                                "sourceField": "___records___",
                            },
                        },
                        "columnOrder": ["col-terms", "col-count"],
                        "incompleteColumns": {},
                        "sampling": 1,
                    }
                }
            }
        },
        "visualization": {
            "legend": {"isVisible": True, "position": "right"},
            "valueLabels": "hide",
            "fittingFunction": "None",
            "axisTitlesVisibilitySettings": {"x": False, "yLeft": True, "yRight": True},
            "tickLabelsVisibilitySettings": {"x": True, "yLeft": True, "yRight": True},
            "labelsOrientation": {"x": 0, "yLeft": 0, "yRight": 0},
            "gridlinesVisibilitySettings": {"x": False, "yLeft": True, "yRight": True},
            "preferredSeriesType": "bar_horizontal",
            "layers": [{
                "layerId": "layer1",
                "accessors": ["col-count"],
                "seriesType": "bar_horizontal",
                "layerType": "data",
                "xAccessor": "col-terms",
            }],
        },
        "query": {"language": "kuery", "query": kql},
        "filters": [],
    }
    refs = [{"type": "index-pattern", "id": dv_id, "name": "indexpattern-datasource-layer-layer1"}]
    return state, refs


def _table_state(dv_id: str, term_field: str, term_label: str, kql: str = "") -> tuple[dict, list]:
    """lnsDatatable top-N breakdown."""
    state = {
        "datasourceStates": {
            "formBased": {
                "currentIndexPatternId": dv_id,
                "layers": {
                    "layer1": {
                        "columns": {
                            "col-terms": {
                                "label": term_label,
                                "dataType": "string",
                                "operationType": "terms",
                                "sourceField": term_field,
                                "isBucketed": True,
                                "scale": "ordinal",
                                "params": {
                                    "size": 15,
                                    "orderBy": {"type": "column", "columnId": "col-count"},
                                    "orderDirection": "desc",
                                    "otherBucket": False,
                                    "missingBucket": False,
                                    "parentFormat": {"id": "terms"},
                                    "include": [], "exclude": [],
                                    "includeIsRegex": False, "excludeIsRegex": False,
                                },
                            },
                            "col-count": {
                                "label": "Count",
                                "dataType": "number",
                                "operationType": "count",
                                "isBucketed": False,
                                "scale": "ratio",
                                "sourceField": "___records___",
                            },
                        },
                        "columnOrder": ["col-terms", "col-count"],
                        "incompleteColumns": {},
                        "sampling": 1,
                    }
                }
            }
        },
        "visualization": {
            "layerId": "layer1",
            "layerType": "data",
            "columns": [
                {"columnId": "col-terms", "isTransposed": False},
                {"columnId": "col-count", "isTransposed": False},
            ],
            "sorting": {"columnId": "col-count", "direction": "desc"},
            "rowHeight": "single",
            "rowHeightLines": 1,
            "headerRowHeight": "single",
            "headerRowHeightLines": 1,
        },
        "query": {"language": "kuery", "query": kql},
        "filters": [],
    }
    refs = [{"type": "index-pattern", "id": dv_id, "name": "indexpattern-datasource-layer-layer1"}]
    return state, refs


def _lens(id_: str, title: str, viz_type: str, state: dict, refs: list) -> dict:
    obj = _obj(
        "lens", id_,
        {
            "title": title,
            "description": "",
            "visualizationType": viz_type,
            "state": state,
            # NOTE: references must NOT appear inside attributes in Kibana 9.x —
            # they live only at the top level of the saved object.
        },
        refs,
    )
    obj["typeMigrationVersion"] = "10.1.0"
    return obj


# ── Map saved object (ES heatmap layer) ─────────────────────────────────────

def _map_obj(id_: str, title: str, dv_id: str, geo_field: str, tooltip_fields: list[str]) -> dict:
    map_state = {
        "zoom": 2,
        "center": {"lon": 0, "lat": 20},
        "timeFilters": {"from": "now-30d", "to": "now"},
        "refreshConfig": {"isPaused": True, "interval": 0},
        "query": {"query": "", "language": "kuery"},
        "filters": [],
        "settings": {
            "initialLocation": "AUTO_FIT_TO_BOUNDS",
            "autoFitToDataBounds": False,
            "backgroundColor": "#ffffff",
            "disableInteractive": False,
            "disableTooltipControl": False,
            "hideToolbarOverlay": False,
            "hideLayerControl": False,
            "hideViewControl": False,
            "initialZoom": 2,
            "maxZoom": 24,
            "minZoom": 0,
            "showTimesliderToggleButton": False,
            "showSpatialFilters": True,
            "spatialFiltersAlpa": 0.3,
            "spatialFiltersFillColor": "#DA8B45",
            "spatialFiltersLineColor": "#DA8B45",
        },
    }
    layer_list = [
        {
            "sourceDescriptor": {
                "type": "EMS_TMS",
                "isAutoSelect": True,
                "lightModeDefault": "road_map_desaturated",
            },
            "id": f"{id_}-basemap",
            "label": None,
            "minZoom": 0,
            "maxZoom": 24,
            "alpha": 1,
            "visible": True,
            "style": {"type": "TILE"},
            "type": "EMS_VECTOR_TILE",
        },
        {
            "id": f"{id_}-heat",
            "label": "Event Density",
            "minZoom": 0,
            "maxZoom": 24,
            "alpha": 0.75,
            "visible": True,
            "type": "HEATMAP",
            "sourceDescriptor": {
                "type": "ES_GEO_GRID",
                "id": f"{id_}-heat-src",
                "indexPatternRefName": "layer_1_source_index_pattern",
                "geoField": geo_field,
                "requestType": "heatmap",
                "resolution": "FINE",
                "applyGlobalQuery": True,
                "applyGlobalTime": True,
                "applyForceRefresh": True,
                "metrics": [{"type": "count"}],
                "buffer": 0.5,
            },
            "style": {"type": "HEATMAP", "colorRampName": "yellow_to_red"},
        },
    ]
    obj = _obj(
        "map", id_,
        {
            "title": title,
            "description": "",
            "mapStateJSON": json.dumps(map_state),
            "layerListJSON": json.dumps(layer_list),
            "uiStateJSON": json.dumps({"isLayerTOCOpen": True, "openTOCDetails": []}),
            "version": 1,
        },
        [{"type": "index-pattern", "id": dv_id, "name": "layer_1_source_index_pattern"}],
    )
    obj["typeMigrationVersion"] = "8.4.0"  # map type ceiling in Kibana 9.x
    return obj


# ── Dashboard builder ────────────────────────────────────────────────────────

def _dashboard(
    id_: str,
    title: str,
    panels: list[dict],  # {type, id, title, x, y, w, h}
) -> dict:
    panels_list = []
    refs = []
    for i, p in enumerate(panels):
        panel_ref = f"panel_{i}"
        panels_list.append({
            "type": p["type"],
            "gridData": {"x": p["x"], "y": p["y"], "w": p["w"], "h": p["h"], "i": str(i)},
            "panelIndex": str(i),
            "embeddableConfig": {"title": p["title"]},
            "panelRefName": panel_ref,
        })
        refs.append({"type": p["type"], "id": p["id"], "name": panel_ref})

    return _obj(
        "dashboard", id_,
        {
            "title": title,
            "description": "",
            "hits": 0,
            "timeRestore": True,
            "timeFrom": "now-30d",
            "timeTo": "now",
            "refreshInterval": {"pause": True, "value": 0},
            "panelsJSON": json.dumps(panels_list),
            "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "hidePanelTitles": False}),
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({"query": {"language": "kuery", "query": ""}, "filter": []})
            },
            "version": 1,
        },
        refs,
    )


# ---------------------------------------------------------------------------
# Build all saved objects
# ---------------------------------------------------------------------------

def build_objects() -> list[dict]:
    objects: list[dict] = []

    # ── Data views ──────────────────────────────────────────────────────────
    pillars = ["identity", "device", "network", "application", "data", "workload", "analytics"]
    for p in pillars:
        objects.append(_dv(f"dv-{p}", f"zt-demo-{p}*"))  # no hyphen: matches bare index + future rollovers
    objects.append(_dv("dv-all", "zt-demo-*"))

    # ── Per-pillar visualizations & dashboards ───────────────────────────────

    # ── 1. Identity ──────────────────────────────────────────────────────────
    dv = "dv-identity"
    s, r = _timeline_state(dv, split_field="event.outcome")
    objects.append(_lens("viz-id-timeline", "Identity: Event Volume by Outcome", "lnsXY", s, r))

    s, r = _metric_state(dv, "Failed Logins", "event.outcome: failure", "#CC5642")
    objects.append(_lens("viz-id-kpi", "Identity: Failed Logins", "lnsMetric", s, r))

    s, r = _bar_terms_state(dv, "source.geo.country_name", "Source Country")
    objects.append(_lens("viz-id-country", "Identity: Top Source Countries", "lnsXY", s, r))

    s, r = _table_state(dv, "user.name", "User", "event.outcome: failure")
    objects.append(_lens("viz-id-table", "Identity: Failed Login by User", "lnsDatatable", s, r))

    objects.append(_map_obj("map-identity", "Identity: Login Geo Heatmap", dv, "source.geo.location", ["user.name", "source.geo.city_name", "event.outcome"]))

    objects.append(_dashboard("dash-identity", "Zero Trust — Identity & Access", [
        {"type": "lens", "id": "viz-id-timeline", "title": "Event Volume by Outcome", "x": 0, "y": 0, "w": 48, "h": 15},
        {"type": "lens", "id": "viz-id-kpi", "title": "Failed Logins", "x": 0, "y": 15, "w": 12, "h": 10},
        {"type": "lens", "id": "viz-id-country", "title": "Top Source Countries", "x": 12, "y": 15, "w": 36, "h": 10},
        {"type": "map", "id": "map-identity", "title": "Login Geo Heatmap", "x": 0, "y": 25, "w": 24, "h": 18},
        {"type": "lens", "id": "viz-id-table", "title": "Failed Logins by User", "x": 24, "y": 25, "w": 24, "h": 18},
    ]))

    # ── 2. Device ────────────────────────────────────────────────────────────
    dv = "dv-device"
    s, r = _timeline_state(dv, split_field="device.compliance_status")
    objects.append(_lens("viz-dev-timeline", "Device: Compliance Status Over Time", "lnsXY", s, r))

    s, r = _metric_state(dv, "Non-Compliant Devices", "device.compliance_status: non_compliant", "#E7664C")
    objects.append(_lens("viz-dev-kpi", "Device: Non-Compliant Count", "lnsMetric", s, r))

    s, r = _bar_terms_state(dv, "host.os.name", "Operating System")
    objects.append(_lens("viz-dev-os", "Device: Events by OS", "lnsXY", s, r))

    s, r = _table_state(dv, "host.hostname", "Hostname", "device.compliance_status: non_compliant")
    objects.append(_lens("viz-dev-table", "Device: Non-Compliant Hosts", "lnsDatatable", s, r))

    objects.append(_dashboard("dash-device", "Zero Trust — Device Posture", [
        {"type": "lens", "id": "viz-dev-timeline", "title": "Compliance Status Over Time", "x": 0, "y": 0, "w": 48, "h": 15},
        {"type": "lens", "id": "viz-dev-kpi", "title": "Non-Compliant Devices", "x": 0, "y": 15, "w": 12, "h": 10},
        {"type": "lens", "id": "viz-dev-os", "title": "Events by OS", "x": 12, "y": 15, "w": 36, "h": 10},
        {"type": "lens", "id": "viz-dev-table", "title": "Non-Compliant Hosts", "x": 0, "y": 25, "w": 48, "h": 18},
    ]))

    # ── 3. Network ───────────────────────────────────────────────────────────
    dv = "dv-network"
    s, r = _timeline_state(dv, split_field="event.action")
    objects.append(_lens("viz-net-timeline", "Network: Traffic by Action", "lnsXY", s, r))

    s, r = _metric_state(dv, "Denied Connections", "event.action: denied", "#CC5642")
    objects.append(_lens("viz-net-kpi", "Network: Denied Connections", "lnsMetric", s, r))

    s, r = _bar_terms_state(dv, "source.geo.country_name", "Source Country", "event.action: denied")
    objects.append(_lens("viz-net-country", "Network: Denied Connections by Country", "lnsXY", s, r))

    s, r = _table_state(dv, "rule.name", "Segmentation Rule")
    objects.append(_lens("viz-net-table", "Network: Micro-Segmentation Rule Hits", "lnsDatatable", s, r))

    objects.append(_map_obj("map-network", "Network: Source Geo Heatmap", dv, "source.geo.location", ["source.ip", "destination.ip", "event.action"]))

    objects.append(_dashboard("dash-network", "Zero Trust — Network", [
        {"type": "lens", "id": "viz-net-timeline", "title": "Traffic by Action", "x": 0, "y": 0, "w": 48, "h": 15},
        {"type": "lens", "id": "viz-net-kpi", "title": "Denied Connections", "x": 0, "y": 15, "w": 12, "h": 10},
        {"type": "lens", "id": "viz-net-country", "title": "Denied by Country", "x": 12, "y": 15, "w": 36, "h": 10},
        {"type": "map", "id": "map-network", "title": "Source Geo Heatmap", "x": 0, "y": 25, "w": 24, "h": 18},
        {"type": "lens", "id": "viz-net-table", "title": "Micro-Segmentation Rule Hits", "x": 24, "y": 25, "w": 24, "h": 18},
    ]))

    # ── 4. Application ───────────────────────────────────────────────────────
    dv = "dv-application"
    s, r = _timeline_state(dv, split_field="event.outcome")
    objects.append(_lens("viz-app-timeline", "Application: Requests by Outcome", "lnsXY", s, r))

    s, r = _metric_state(dv, "4xx/5xx Errors", "http.response.status_code >= 400", "#E7664C")
    objects.append(_lens("viz-app-kpi", "Application: HTTP Error Count", "lnsMetric", s, r))

    s, r = _bar_terms_state(dv, "service.name", "Service")
    objects.append(_lens("viz-app-services", "Application: Events by Service", "lnsXY", s, r))

    s, r = _table_state(dv, "url.path", "Endpoint", "http.response.status_code >= 400")
    objects.append(_lens("viz-app-table", "Application: Top Error Endpoints", "lnsDatatable", s, r))

    objects.append(_dashboard("dash-application", "Zero Trust — Application", [
        {"type": "lens", "id": "viz-app-timeline", "title": "Requests by Outcome", "x": 0, "y": 0, "w": 48, "h": 15},
        {"type": "lens", "id": "viz-app-kpi", "title": "HTTP Error Count", "x": 0, "y": 15, "w": 12, "h": 10},
        {"type": "lens", "id": "viz-app-services", "title": "Events by Service", "x": 12, "y": 15, "w": 36, "h": 10},
        {"type": "lens", "id": "viz-app-table", "title": "Top Error Endpoints", "x": 0, "y": 25, "w": 48, "h": 18},
    ]))

    # ── 5. Data / DLP ────────────────────────────────────────────────────────
    dv = "dv-data"
    s, r = _timeline_state(dv, split_field="data_classification.level")
    objects.append(_lens("viz-dlp-timeline", "Data: Events by Classification", "lnsXY", s, r))

    s, r = _metric_state(dv, "DLP Blocks", "dlp.action: block", "#CC5642")
    objects.append(_lens("viz-dlp-kpi", "Data: DLP Blocks", "lnsMetric", s, r))

    s, r = _bar_terms_state(dv, "dlp.rule_name", "DLP Rule")
    objects.append(_lens("viz-dlp-rules", "Data: Top DLP Rules Triggered", "lnsXY", s, r))

    s, r = _table_state(dv, "user.name", "User", "dlp.action: block OR dlp.action: quarantine")
    objects.append(_lens("viz-dlp-table", "Data: Users with DLP Violations", "lnsDatatable", s, r))

    objects.append(_dashboard("dash-data", "Zero Trust — Data & DLP", [
        {"type": "lens", "id": "viz-dlp-timeline", "title": "Events by Classification", "x": 0, "y": 0, "w": 48, "h": 15},
        {"type": "lens", "id": "viz-dlp-kpi", "title": "DLP Blocks", "x": 0, "y": 15, "w": 12, "h": 10},
        {"type": "lens", "id": "viz-dlp-rules", "title": "Top DLP Rules Triggered", "x": 12, "y": 15, "w": 36, "h": 10},
        {"type": "lens", "id": "viz-dlp-table", "title": "Users with DLP Violations", "x": 0, "y": 25, "w": 48, "h": 18},
    ]))

    # ── 6. Workload ──────────────────────────────────────────────────────────
    dv = "dv-workload"
    s, r = _timeline_state(dv, split_field="event.action")
    objects.append(_lens("viz-wl-timeline", "Workload: Events by Action", "lnsXY", s, r))

    s, r = _metric_state(dv, "Runtime Anomalies", "event.action: anomaly-detected OR event.action: runtime-alert", "#CC5642")
    objects.append(_lens("viz-wl-kpi", "Workload: Runtime Anomalies", "lnsMetric", s, r))

    s, r = _bar_terms_state(dv, "cloud.provider", "Cloud Provider")
    objects.append(_lens("viz-wl-cloud", "Workload: Events by Cloud Provider", "lnsXY", s, r))

    s, r = _table_state(dv, "container.name", "Container", "event.action: anomaly-detected OR event.action: runtime-alert")
    objects.append(_lens("viz-wl-table", "Workload: Containers with Anomalies", "lnsDatatable", s, r))

    objects.append(_dashboard("dash-workload", "Zero Trust — Workload", [
        {"type": "lens", "id": "viz-wl-timeline", "title": "Events by Action", "x": 0, "y": 0, "w": 48, "h": 15},
        {"type": "lens", "id": "viz-wl-kpi", "title": "Runtime Anomalies", "x": 0, "y": 15, "w": 12, "h": 10},
        {"type": "lens", "id": "viz-wl-cloud", "title": "Events by Cloud Provider", "x": 12, "y": 15, "w": 36, "h": 10},
        {"type": "lens", "id": "viz-wl-table", "title": "Containers with Anomalies", "x": 0, "y": 25, "w": 48, "h": 18},
    ]))

    # ── 7. Analytics / Policy Engine ─────────────────────────────────────────
    dv = "dv-analytics"
    s, r = _timeline_state(dv, split_field="policy.result")
    objects.append(_lens("viz-an-timeline", "Analytics: Policy Results Over Time", "lnsXY", s, r))

    s, r = _avg_metric_state(dv, "Avg Risk Score", "risk_score", "#E7664C")
    objects.append(_lens("viz-an-kpi", "Analytics: Average Risk Score", "lnsMetric", s, r))

    s, r = _bar_terms_state(dv, "policy.name", "Policy", "policy.result: deny")
    objects.append(_lens("viz-an-policies", "Analytics: Top Policies Denying Requests", "lnsXY", s, r))

    s, r = _table_state(dv, "user.name", "User", "policy.result: deny OR alert.severity: critical")
    objects.append(_lens("viz-an-table", "Analytics: High-Risk Users", "lnsDatatable", s, r))

    objects.append(_dashboard("dash-analytics", "Zero Trust — Analytics & Policy Engine", [
        {"type": "lens", "id": "viz-an-timeline", "title": "Policy Results Over Time", "x": 0, "y": 0, "w": 48, "h": 15},
        {"type": "lens", "id": "viz-an-kpi", "title": "Avg Risk Score", "x": 0, "y": 15, "w": 12, "h": 10},
        {"type": "lens", "id": "viz-an-policies", "title": "Top Policies Denying", "x": 12, "y": 15, "w": 36, "h": 10},
        {"type": "lens", "id": "viz-an-table", "title": "High-Risk Users", "x": 0, "y": 25, "w": 48, "h": 18},
    ]))

    # ── 8. Executive Summary ─────────────────────────────────────────────────
    dv = "dv-all"

    # Overall event volume
    s, r = _timeline_state(dv)
    objects.append(_lens("viz-exec-timeline", "Exec: All Pillar Events Over Time", "lnsXY", s, r))

    # One KPI per pillar (reuse dv-all with KQL filter on event.dataset)
    exec_kpis = [
        ("viz-exec-kpi-id", "Identity: Failed Logins",
         "event.dataset: zero_trust.identity AND event.outcome: failure", "#CC5642"),
        ("viz-exec-kpi-dev", "Device: Non-Compliant",
         "event.dataset: zero_trust.device AND device.compliance_status: non_compliant", "#E7664C"),
        ("viz-exec-kpi-net", "Network: Denied",
         "event.dataset: zero_trust.network AND event.action: denied", "#D36086"),
        ("viz-exec-kpi-app", "Application: Errors",
         "event.dataset: zero_trust.application AND http.response.status_code >= 400", "#9170B8"),
        ("viz-exec-kpi-dlp", "DLP: Blocks",
         "event.dataset: zero_trust.data AND dlp.action: block", "#6092C0"),
        ("viz-exec-kpi-wl", "Workload: Anomalies",
         "event.dataset: zero_trust.workload AND (event.action: anomaly-detected OR event.action: runtime-alert)", "#54B399"),
        ("viz-exec-kpi-an", "High-Risk Policy Denials",
         "event.dataset: zero_trust.analytics AND policy.result: deny", "#DA8B45"),
    ]
    colors = ["#CC5642", "#E7664C", "#D36086", "#9170B8", "#6092C0", "#54B399", "#DA8B45"]
    for (vid, label, kql, color), _ in zip(exec_kpis, colors):
        s, r = _metric_state(dv, label, kql, color)
        objects.append(_lens(vid, f"Exec: {label}", "lnsMetric", s, r))

    # Anomalies by pillar
    s, r = _bar_terms_state(dv, "event.dataset", "Pillar", "tags: anomaly")
    objects.append(_lens("viz-exec-anomalies", "Exec: Anomalies by Pillar", "lnsXY", s, r))

    kpi_w = 48 // 7  # ~6 columns each, last one gets remainder
    exec_panels = [
        {"type": "lens", "id": "viz-exec-timeline", "title": "All Pillar Events Over Time",
         "x": 0, "y": 0, "w": 48, "h": 15},
    ]
    for i, (vid, label, _, _) in enumerate(exec_kpis):
        x = i * kpi_w
        w = kpi_w if i < 6 else (48 - 6 * kpi_w)
        exec_panels.append({"type": "lens", "id": vid, "title": label,
                             "x": x, "y": 15, "w": w, "h": 10})
    exec_panels.append({"type": "lens", "id": "viz-exec-anomalies", "title": "Anomalies by Pillar",
                        "x": 0, "y": 25, "w": 48, "h": 15})

    objects.append(_dashboard("dash-executive", "Zero Trust — Executive Summary", exec_panels))

    return objects


# ---------------------------------------------------------------------------
# Write NDJSON
# ---------------------------------------------------------------------------

def main() -> None:
    objects = build_objects()
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        for obj in objects:
            f.write(json.dumps(obj, separators=(",", ":")) + "\n")
    print(f"Wrote {len(objects)} saved objects → {OUT_PATH}")


if __name__ == "__main__":
    main()

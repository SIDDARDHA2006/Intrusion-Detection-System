import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi, beforeEach } from "vitest";
import { OverviewPage } from "../pages/OverviewPage";
import { TrafficAnalysisPage } from "../pages/TrafficAnalysisPage";
import { ModelPerformancePage } from "../pages/ModelPerformancePage";
import { LoginPage } from "../pages/LoginPage";
import { api } from "../api/client";

vi.mock("../api/client", () => ({
  api: {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
  },
  extractApiError: (err, fallback) => err?.message || fallback,
  artifactUrl: (cat, file) => `/api/artifacts/${cat}/${file}`,
}));

describe("NetSentinel Frontend Pages", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders loading state and populated Overview dashboard stats", async () => {
    api.get.mockResolvedValueOnce({
      data: {
        total_records_analysed: 120,
        total_detected_threats: 35,
        benign_traffic_count: 85,
        malicious_traffic_count: 35,
        critical_threats_count: 12,
        threat_detection_rate: 29.17,
        active_model_version: "v1.1.0",
        is_demo_data: false,
        attack_distribution: [{ category: "DDoS", count: 20 }],
        severity_distribution: [{ level: "CRITICAL", count: 12 }],
        traffic_timeline: [{ label: "Batch #1", benign: 85, malicious: 35 }],
        recent_alerts: [],
      },
    });

    render(
      <MemoryRouter>
        <OverviewPage />
      </MemoryRouter>
    );

    expect(screen.getByText(/Loading SOC telemetry/i)).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText("Security Operations Overview")).toBeInTheDocument();
      expect(screen.getByText("120")).toBeInTheDocument();
      expect(screen.getByText("29.17%")).toBeInTheDocument();
    });
  });

  it("renders empty state when zero records have been analysed", async () => {
    api.get.mockResolvedValueOnce({
      data: {
        total_records_analysed: 0,
        total_detected_threats: 0,
        benign_traffic_count: 0,
        malicious_traffic_count: 0,
        critical_threats_count: 0,
        threat_detection_rate: 0,
        active_model_version: "v1.1.0",
        is_demo_data: false,
        attack_distribution: [],
        severity_distribution: [],
        traffic_timeline: [],
        recent_alerts: [],
      },
    });

    render(
      <MemoryRouter>
        <OverviewPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/No Traffic Analysed Yet/i)).toBeInTheDocument();
    });
  });

  it("renders error state when API fails", async () => {
    api.get.mockRejectedValueOnce(new Error("Backend offline"));

    render(
      <MemoryRouter>
        <OverviewPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/Failed to load Overview Dashboard/i)).toBeInTheDocument();
      expect(screen.getByText(/Backend offline/i)).toBeInTheDocument();
    });
  });

  it("renders TrafficAnalysisPage upload interface and Single-Flow Inspector tab", () => {
    render(
      <MemoryRouter>
        <TrafficAnalysisPage />
      </MemoryRouter>
    );
    expect(screen.getByText(/Traffic Analysis & CSV Inspection/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Run ANN Analysis/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Single-Flow Inspector/i })).toBeInTheDocument();
  });

  it("renders ModelPerformancePage with metrics and comparison", async () => {
    api.get
      .mockResolvedValueOnce({
        data: {
          version: "v1.1.0",
          ann_metrics: {
            accuracy: 0.985,
            precision_macro: 0.88,
            recall_macro: 0.94,
            f1_macro: 0.90,
            f1_weighted: 0.985,
            roc_auc_macro: 0.998,
          },
          model_comparison: {
            "ANN (TensorFlow/Keras)": { accuracy: 0.985, f1_macro: 0.90, f1_weighted: 0.985, roc_auc_macro: 0.998, inference_ms_per_1k: 0.5 },
          },
          training_history: { accuracy: [0.95], val_accuracy: [0.96], loss: [0.2], val_loss: [0.15] },
          selection_rationale: "Verified on held-out test set.",
        },
      })
      .mockResolvedValueOnce({
        data: {
          metadata: {
            dataset: { name: "CICIDS2017", split_counts: { test: 378355 } },
            architecture: [],
            training_config: { optimizer: "Adam" },
          },
        },
      });

    render(
      <MemoryRouter>
        <ModelPerformancePage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/ANN Model Performance & Evaluation/i)).toBeInTheDocument();
      expect(screen.getByText("v1.1.0")).toBeInTheDocument();
      expect(screen.getAllByText("98.50%").length).toBeGreaterThan(0);
    });
  });

  it("authenticates production users and stores the access token", async () => {
    api.get.mockResolvedValueOnce({ data: { environment: "production" } });
    api.post.mockResolvedValueOnce({ data: { access_token: "test-access-token" } });
    const storage = { setItem: vi.fn() };
    vi.stubGlobal("localStorage", storage);

    render(
      <MemoryRouter>
        <LoginPage />
      </MemoryRouter>,
    );

    await screen.findByLabelText("Username");
    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "admin" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "test-password" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));

    await waitFor(() => {
      expect(api.post).toHaveBeenCalledWith("/auth/login", {
        username: "admin",
        password: "test-password",
      });
      expect(storage.setItem).toHaveBeenCalledWith("netsentinel_token", "test-access-token");
    });
    vi.unstubAllGlobals();
  });
});

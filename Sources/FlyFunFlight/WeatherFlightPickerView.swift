import FlyFunCommon
import RZFlight
import SwiftUI

/// Sheet that lists the pilot's flights from flyfun-weather and imports the
/// chosen one as a `FlightExchange`. The caller maps the payload into its own
/// flight; the sheet dismisses itself after `onImport`.
///
/// Upcoming flights come first, soonest at the top, then past ones, most
/// recent first.
@MainActor
public struct WeatherFlightPickerView: View {
    @Environment(\.dismiss) private var dismiss

    private let service: WeatherImportService

    /// Delivers the chosen flight. The sheet dismisses itself afterward.
    private let onImport: (FlightExchange) -> Void

    @State private var phase: Phase = .loading
    @State private var flights = WeatherFlightList(upcoming: [], past: [])
    @State private var importingID: String?
    @State private var errorMessage: String?

    private enum Phase: Equatable {
        case loading
        case loaded
        case failed(String)
    }

    /// - Parameters:
    ///   - baseURL: weather's base URL, e.g. `https://weather.flyfun.aero`.
    ///   - session: the app's FlyFun session; its account is the one whose
    ///     flights are listed.
    ///   - onImport: receives the chosen flight.
    public init(
        baseURL: URL,
        session: RollingBearerSession,
        onImport: @escaping (FlightExchange) -> Void
    ) {
        self.service = WeatherImportService(baseURL: baseURL, session: session)
        self.onImport = onImport
    }

    /// Flight times in UTC, as filed: "1 Jun 2026 09:00Z" (month in the
    /// device language).
    private static let dateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "d MMM yyyy HH:mm'Z'"
        f.timeZone = TimeZone(identifier: "UTC")
        return f
    }()

    public var body: some View {
        NavigationStack {
            content
                .navigationTitle(localized("Import from Weather"))
                #if os(iOS)
                .navigationBarTitleDisplayMode(.inline)
                #endif
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        // Disabled mid-import: the import Task is unstructured,
                        // so dismissing wouldn't cancel it and it would deliver
                        // a flight after the sheet is gone.
                        Button(localized("Cancel")) { dismiss() }
                            .disabled(importingID != nil)
                    }
                }
        }
        #if os(macOS)
        .frame(minWidth: 400, minHeight: 300)
        #endif
        .task { await load() }
        .alert(localized("Import Failed"), isPresented: errorBinding) {
            Button(localized("OK"), role: .cancel) {}
        } message: {
            Text(verbatim: errorMessage ?? "")
        }
    }

    @ViewBuilder
    private var content: some View {
        switch phase {
        case .loading:
            ProgressView(localized("Loading your flights…"))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .failed(let message):
            ContentUnavailableView {
                Label(localized("Couldn't load flights"), systemImage: "cloud.slash")
            } description: {
                Text(verbatim: message)
            } actions: {
                Button(localized("Retry")) { Task { await load() } }
            }
        case .loaded:
            if flights.isEmpty {
                ContentUnavailableView(
                    localized("No flights"),
                    systemImage: "airplane",
                    description: Text(verbatim: localized("Flights you plan in FlyFun Weather appear here."))
                )
            } else {
                List {
                    if !flights.upcoming.isEmpty {
                        Section(localized("Upcoming")) {
                            ForEach(flights.upcoming) { flight in rowButton(flight) }
                        }
                    }
                    if !flights.past.isEmpty {
                        Section(localized("Past")) {
                            ForEach(flights.past) { flight in rowButton(flight) }
                        }
                    }
                }
            }
        }
    }

    private func rowButton(_ flight: WeatherFlightSummary) -> some View {
        Button {
            Task { await importFlight(flight) }
        } label: {
            row(flight)
        }
        .disabled(importingID != nil)
    }

    @ViewBuilder
    private func row(_ flight: WeatherFlightSummary) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: flight.routeLabel)
                    .font(.system(.body, design: .monospaced))
                Text(verbatim: Self.dateFormatter.string(from: flight.departureTime))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if importingID == flight.id {
                ProgressView()
            } else {
                Image(systemName: "square.and.arrow.down")
                    .foregroundStyle(.secondary)
            }
        }
        .contentShape(Rectangle())
    }

    private var errorBinding: Binding<Bool> {
        Binding(
            get: { errorMessage != nil && phase == .loaded },
            set: { if !$0 { errorMessage = nil } }
        )
    }

    private func load() async {
        phase = .loading
        // Clear any prior import error so it can't re-surface once the list
        // returns to .loaded.
        errorMessage = nil
        do {
            flights = try await service.listFlights()
            phase = .loaded
        } catch {
            phase = .failed(error.localizedDescription)
        }
    }

    private func importFlight(_ flight: WeatherFlightSummary) async {
        guard importingID == nil else { return }
        importingID = flight.id
        defer { importingID = nil }
        do {
            let exchange = try await service.exportFlight(id: flight.id)
            onImport(exchange)
            dismiss()
        } catch {
            // Stay on the list so the pilot can pick another flight.
            errorMessage = error.localizedDescription
        }
    }
}

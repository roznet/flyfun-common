import FlyFunCommon
import SwiftUI

/// Date, time and timezone entry for one end of a flight.
///
/// Binds to the absolute instant, and keeps the display timezone as view state.
/// Everything shown is derived from those two on each render through
/// ``ZonedWallClock``, so there is no second copy of the time to keep in sync:
///
/// - switching the timezone re-displays the same moment rather than
///   reinterpreting the digits as a different one;
/// - an edit that crosses midnight moves the day;
/// - DST resolves against the flight's own date rather than today's.
///
/// The field takes timezones (IANA ids such as `"Europe/Paris"`), not airports:
/// each app finds an airport's zone its own way (forms with a geocoder and a
/// cache, boarding offline from a shape file), and passes the result in. The
/// lists may fill in later as lookups land: the field follows them.
@MainActor
public struct FlightDateTimeField: View {

    /// Which end of the flight this field edits.
    let end: FlightEnd

    /// The absolute moment being edited.
    @Binding var instant: Date

    /// The zone of this field's own airport (the origin for a departure, the
    /// destination for an arrival), adopted while the selection is still the
    /// untouched UTC default. `nil` while unknown.
    let preferredTimeZoneId: String?

    /// Zones offered besides UTC, in route order. Duplicates, empty and unknown
    /// ids are dropped; the preferred zone is added at the end if missing.
    let timeZoneIds: [String]

    /// Minutes the picker steps by. Five keeps the menu short enough to scan
    /// while still covering the times a slot or an ETA is actually filed at.
    let minuteStep: Int

    @State private var timeZoneId = ZonedWallClock.utcIdentifier

    public init(
        end: FlightEnd,
        instant: Binding<Date>,
        preferredTimeZoneId: String?,
        timeZoneIds: [String],
        minuteStep: Int = 5
    ) {
        self.end = end
        self._instant = instant
        self.preferredTimeZoneId = preferredTimeZoneId
        self.timeZoneIds = timeZoneIds
        self.minuteStep = minuteStep
    }

    private var clock: ZonedWallClock {
        ZonedWallClock(instant: instant, timeZoneId: timeZoneId)
    }

    /// Zones offered, in the given order, de-duplicated, unknown ids dropped.
    private var availableZoneIds: [String] {
        Self.availableZoneIds(timeZoneIds, preferred: preferredTimeZoneId)
    }

    /// The preferred zone, if it is a zone this device knows.
    private var validPreferredZoneId: String? {
        guard let id = preferredTimeZoneId, TimeZone(identifier: id) != nil else { return nil }
        return id
    }

    private var zoneOptions: [ZonedTimeZoneOption] {
        ZonedWallClock.timeZoneOptions(for: availableZoneIds, at: instant)
    }

    public var body: some View {
        Group {
            DatePicker(
                end.dateTitle,
                selection: Binding(
                    get: { clock.dateProxy },
                    set: { instant = clock.settingDateProxy($0).instant }
                ),
                displayedComponents: .date
            )

            LabeledContent(end.timeTitle) {
                HStack(spacing: 2) {
                    Picker(localized("Hour"), selection: Binding(
                        get: { clock.hour },
                        set: { instant = clock.settingHour($0).instant }
                    )) {
                        ForEach(0..<24, id: \.self) { hour in
                            Text(verbatim: String(format: "%02d", hour)).tag(hour)
                        }
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                    .accessibilityIdentifier("\(end.identifier)HourPicker")

                    Text(verbatim: ":").foregroundStyle(.secondary)

                    Picker(localized("Minute"), selection: Binding(
                        get: { clock.minuteOption(step: minuteStep) },
                        set: { instant = clock.settingMinute($0).instant }
                    )) {
                        ForEach(ZonedWallClock.minuteOptions(step: minuteStep), id: \.self) { minute in
                            Text(verbatim: String(format: "%02d", minute)).tag(minute)
                        }
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                    .accessibilityIdentifier("\(end.identifier)MinutePicker")
                }
            }

            Picker(end.zoneTitle, selection: $timeZoneId) {
                ForEach(zoneOptions) { option in
                    Text(verbatim: option.label).tag(option.identifier)
                }
            }
            .pickerStyle(.menu)
            .accessibilityIdentifier("\(end.identifier)ZonePicker")
        }
        .onChange(of: availableZoneIds, initial: true) { syncSelection() }
        .onChange(of: validPreferredZoneId, initial: true) { syncSelection() }
    }

    /// Keep the selected zone present in the options, and adopt the preferred
    /// zone while the selection is still the untouched UTC default.
    ///
    /// Done here rather than while building the options, because a picker whose
    /// selection is absent from its own list renders blank, and because
    /// adjusting state during a render is not allowed.
    private func syncSelection() {
        timeZoneId = ZonedWallClock.resolvedTimeZoneId(
            current: timeZoneId,
            available: availableZoneIds,
            preferred: validPreferredZoneId
        )
    }

    /// The zones to offer besides UTC: in order, without duplicates, empty or
    /// unknown ids, and with the preferred zone appended when it is missing,
    /// so the field's own airport can always be chosen.
    nonisolated static func availableZoneIds(_ ids: [String], preferred: String?) -> [String] {
        var result: [String] = []
        for id in ids + [preferred ?? ""] where !id.isEmpty && TimeZone(identifier: id) != nil {
            if !result.contains(id) { result.append(id) }
        }
        return result
    }
}

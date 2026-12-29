import Foundation

/// Which end of the flight a ``FlightDateTimeField`` edits.
///
/// Row titles are whole phrases rather than a prefix glued to "Date"/"Time",
/// so each one translates as a unit ("Heure de départ", not "Departure
/// Heure"). ``identifier`` stays untranslated for accessibility identifiers.
public enum FlightEnd: Sendable, Hashable {
    case departure, arrival

    /// Untranslated, for accessibility identifiers ("DepartureHourPicker").
    public var identifier: String { self == .departure ? "Departure" : "Arrival" }

    public var dateTitle: String {
        self == .departure ? localized("Departure Date") : localized("Arrival Date")
    }

    public var timeTitle: String {
        self == .departure ? localized("Departure Time") : localized("Arrival Time")
    }

    public var zoneTitle: String {
        self == .departure ? localized("Departure Zone") : localized("Arrival Zone")
    }
}

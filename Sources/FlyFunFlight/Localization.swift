import Foundation

/// Looks a text up in this package's own String Catalog
/// (`Resources/Localizable.xcstrings`), not the app's.
///
/// SwiftUI initialisers that take a string literal (`Text("Retry")`,
/// `Button("Cancel")`) look in the app's main bundle, where these keys don't
/// exist, so every visible text in this module goes through here and is passed
/// on as a plain `String`.
func localized(_ key: String.LocalizationValue) -> String {
    String(localized: key, bundle: .module)
}

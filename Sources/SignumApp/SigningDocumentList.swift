#if os(macOS)
import SwiftUI
import AppKit
import SignumCore

/// The session's documents. Built from SwiftUI views rather than `List`: a
/// `List` is an AppKit table, and Tab never left it for the inspector. The list
/// is one keyboard stop; ↑/↓ change the document and Delete removes it.
struct SigningDocumentList: View {
    let documents: [BatchDocument]
    let selectedID: UUID?
    let canSelect: Bool
    let canRemove: (UUID) -> Bool
    let select: (UUID) -> Void
    let remove: (UUID) -> Void
    @FocusState private var focused: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(spacing: 2) {
                    ForEach(documents) { entry in row(entry).id(entry.id) }
                }.padding(4)
            }
            .focusable()
            .focused($focused)
            .onMoveCommand { direction in
                guard canSelect, let index = documents.firstIndex(where: { $0.id == selectedID }) ?? documents.indices.first else { return }
                let target: Int
                switch direction {
                case .up: target = max(index - 1, 0)
                case .down: target = min(index + 1, documents.count - 1)
                default: return
                }
                select(documents[target].id)
                proxy.scrollTo(documents[target].id)
            }
            .onDeleteCommand { if let selectedID { removeAnimated(selectedID) } }
            .accessibilityElement(children: .contain)
            .accessibilityLabel("Documenti")
            .accessibilityHint("Frecce su e giù: cambia documento · Elimina: rimuovi dalla sessione")
        }
    }

    private func row(_ entry: BatchDocument) -> some View {
        let selected = entry.id == selectedID
        let name = entry.snapshot.originalURL.lastPathComponent
        return HStack(spacing: 8) {
            Image(systemName: BatchWorkspaceSummary.symbol(entry.state))
            Text(name).lineLimit(1).truncationMode(.middle)
            Spacer(minLength: 4)
            Text(BatchWorkspaceSummary.status(entry.state)).font(.caption).foregroundStyle(.secondary)
            SessionRemovalButton(name: name, disabled: !canRemove(entry.id)) { remove(entry.id) }
        }
        .padding(.horizontal, 8).frame(height: 26)
        .background(RoundedRectangle(cornerRadius: 5).fill(selected
            ? (focused ? Color.accentColor.opacity(0.28) : Color.secondary.opacity(0.18)) : .clear))
        .contentShape(Rectangle())
        .onTapGesture { if canSelect { select(entry.id) }; focused = true }
        .help(name + (entry.result.isEmpty ? "" : "\n" + entry.result))
        .accessibilityElement(children: .contain)
        .accessibilityLabel(name + ", " + BatchWorkspaceSummary.status(entry.state))
        .accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
        .accessibilityAction { if canSelect { select(entry.id) } }
        .accessibilityAction(named: Text("Rimuovi dalla sessione")) { removeAnimated(entry.id) }
    }

    private func removeAnimated(_ id: UUID) {
        guard canRemove(id) else { return }
        withAnimation(reduceMotion ? nil : .default) { remove(id) }
    }
}
#endif

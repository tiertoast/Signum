#if os(macOS)
import XCTest
import PDFKit
@testable import SignumApp

@MainActor final class StampKeyboardPlacementTests: XCTestCase {
    func document(rotation: Int = 0) throws -> PDFDocument {
        let data = NSMutableData()
        var box = CGRect(x: 0, y: 0, width: 595, height: 842)
        let consumer = try XCTUnwrap(CGDataConsumer(data: data as CFMutableData))
        let context = try XCTUnwrap(CGContext(consumer: consumer, mediaBox: &box, nil))
        context.beginPDFPage(nil); context.endPDFPage(); context.closePDF()
        let document = try XCTUnwrap(PDFDocument(data: data as Data))
        document.page(at: 0)?.rotation = rotation
        return document
    }
    func view(_ document: PDFDocument) -> (PlacementPDFView, () -> [CGPoint]) {
        let view = PlacementPDFView(frame: CGRect(x: 0, y: 0, width: 600, height: 860))
        view.install(document: document, pageIndex: 0); view.layoutSubtreeIfNeeded()
        var points: [CGPoint] = []
        view.onChoose = { _, point in points.append(point) }
        view.stamp = CGRect(x: 100, y: 100, width: 240, height: 90)
        return (view, { points })
    }

    func testArrowNudgeMovesTheStampCentreBySteps() throws {
        let (view, points) = view(try document())
        XCTAssertTrue(view.acceptsFirstResponder)
        XCTAssertTrue(view.nudge(by: .init(dx: 10, dy: 0)))
        XCTAssertEqual(points().last?.x ?? 0, 230, accuracy: 0.5); XCTAssertEqual(points().last?.y ?? 0, 145, accuracy: 0.5)
        view.nudge(by: .init(dx: 0, dy: -1))
        XCTAssertEqual(points().last?.y ?? 0, 144, accuracy: 0.5)
    }

    func testRotatedPageMovesAsSeenOnScreen() throws {
        let (view, points) = view(try document(rotation: 90))
        view.nudge(by: .init(dx: 10, dy: 0))
        let moved = try XCTUnwrap(points().last)
        // On a page rotated 90°, "right on screen" is along the page's y axis.
        XCTAssertEqual(abs(moved.y - 145), 10, accuracy: 0.5); XCTAssertEqual(moved.x, 220, accuracy: 0.5)
    }

    func testQuickPositionsLandInsideThePage() throws {
        let (view, points) = view(try document())
        for position in StampQuickPosition.allCases { view.place(at: position) }
        let all = points()
        XCTAssertEqual(all.count, StampQuickPosition.allCases.count)
        XCTAssertEqual(all[0].x, 595 - 24 - 120, accuracy: 1); XCTAssertEqual(all[0].y, 24 + 45, accuracy: 1)   // bottom right
        XCTAssertEqual(all[3].y, 842 - 24 - 45, accuracy: 1)                                                   // top right
        XCTAssertEqual(all[5].x, 297.5, accuracy: 1); XCTAssertEqual(all[5].y, 421, accuracy: 1)                 // centre
        XCTAssertEqual(Set(StampQuickPosition.allCases.map(\.title)).count, StampQuickPosition.allCases.count)
    }

    func testInvisibleSignatureHasNothingToMove() throws {
        let (view, points) = view(try document())
        view.stamp = nil
        XCTAssertFalse(view.acceptsFirstResponder)
        XCTAssertFalse(view.nudge(by: .init(dx: 10, dy: 0)))
        view.place(at: .centre)
        XCTAssertTrue(points().isEmpty)
        XCTAssertEqual(view.accessibilityLabel(), "Anteprima del documento")
    }
}
#endif

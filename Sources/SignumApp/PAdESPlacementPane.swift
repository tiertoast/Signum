#if os(macOS)
import SwiftUI
import AppKit
import PDFKit
import UniformTypeIdentifiers
import SignumCore

struct PAdESPlacement: Equatable {
    let pageIndex: Int
    let rectangle: CGRect
    var appearance: RenderedPAdESAppearance? = nil
    var draft: PAdESAppearanceConfiguration? = nil
}

struct PAdESPlacementPane: View {
    let snapshot: DocumentSnapshot
    let previewReady: (UUID, Bool) -> Void
    let holder: String
    var certificateDER: Data? = nil
    @Binding var placement: PAdESPlacement?
    @State private var configuration = PAdESAppearanceConfiguration()
    @State private var imageURL: URL?
    @State private var pdfDocument: PDFDocument?
    @State private var rendered: RenderedPAdESAppearance?
    @State private var issue = ""
    @State private var renderID = UUID()
    @State private var rendering = false
    @State private var annotationReady = false
    @State private var renderedDER: Data?
    @State private var isPlacing = false
    @State private var isActive = false
    @State private var initializationIssue: String?
    /// Keyboard placement: a quick position chosen in the picker, applied by the PDF view.
    @State private var quickPosition: (id: UUID, position: StampQuickPosition)?
    @StateObject private var renderCoordinator = PAdESRenderCoordinator()
    init(snapshot:DocumentSnapshot, previewReady:@escaping (UUID,Bool)->Void, holder:String,
         certificateDER:Data? = nil, placement:Binding<PAdESPlacement?>,
         renderCoordinator:PAdESRenderCoordinator? = nil) {
        self.snapshot = snapshot; self.previewReady = previewReady; self.holder = holder
        self.certificateDER = certificateDER; _placement = placement
        _renderCoordinator = StateObject(wrappedValue:renderCoordinator ?? PAdESRenderCoordinator())
    }
    private var crop: CGRect { crop(for:configuration.pageIndex) }
    private func crop(for index:Int)->CGRect {
        guard let page = pdfDocument?.page(at:index)?.pageRef else { return .zero }
        return page.getBoxRect(.cropBox).intersection(page.getBoxRect(.mediaBox))
    }
    private func rotation(for index:Int)->Int { Int(pdfDocument?.page(at:index)?.pageRef?.rotationAngle ?? 0) }
    private func geometry(for index:Int) throws -> PAdESPageGeometry {
        guard let page=pdfDocument?.page(at:index)?.pageRef else {throw SignumError.module("Pagina PDF non disponibile.")}
        return try PAdESPageGeometry(page:page)
    }
    private var contentSize:CGSize {
        let raw=(try? configuration.contentSize(pageRotation:rotation(for:configuration.pageIndex))) ?? configuration.rectangle.size
        return CGSize(width:raw.width*configuration.effectiveUserUnit,height:raw.height*configuration.effectiveUserUnit)
    }
    var body: some View {
        GroupBox("Firma grafica PAdES") {
            VStack(alignment:.leading, spacing:8) {
                HStack {
                    Spacer()
                    Picker("Pagina", selection:editing(\.pageIndex)) {
                        ForEach(0..<max(1,pdfDocument?.pageCount ?? 0),id:\.self) { Text("\($0+1)").tag($0) }
                    }.frame(width:150)
                }
                if configuration.visible {
                    HStack {
                        Picker("Orientamento",selection:editing(\.orientation)) {
                            ForEach(PAdESAppearanceOrientation.allCases,id:\.self) { Text($0.title).tag($0) }
                        }.frame(width:240)
                        Text("Angoli in senso orario rispetto alla lettura sullo schermo.").font(.caption).foregroundStyle(.secondary)
                    }
                    HStack {
                        Toggle("Nome dal certificato",isOn:editing(\.showSigner))
                        Toggle("Firmato digitalmente",isOn:editing(\.showLabel))
                        Toggle("Data locale",isOn:Binding(get:{configuration.localDate != nil},set:{ value in change { $0.localDate = value ? Date() : nil } }))
                    }.font(.caption)
                    TextField("Testo personalizzato (distinto dall'identità del certificato)",text:editing(\.customText)).textFieldStyle(.roundedBorder)
                    HStack {
                        Button("PNG o JPEG…") { chooseImage() }
                        if configuration.image != nil { Button("Rimuovi immagine") { imageURL=nil; change { $0.image = nil } } }
                        Picker("Allineamento",selection:editing(\.alignment)) {
                            Text("Sinistra").tag(PAdESAppearanceConfiguration.Alignment.leading)
                            Text("Centro").tag(PAdESAppearanceConfiguration.Alignment.center)
                            Text("Destra").tag(PAdESAppearanceConfiguration.Alignment.trailing)
                        }.frame(width:180)
                        Stepper("Testo \(Int(configuration.fontSize)) pt",value:editing(\.fontSize),in:7...18)
                    }
                    HStack {
                        Menu("Sposta il timbro") {
                            ForEach(StampQuickPosition.allCases, id: \.self) { position in
                                Button(position.title) { quickPosition = (UUID(), position) }
                            }
                        }.frame(width: 200)
                        .help("Posiziona il timbro senza mouse. Con l’anteprima selezionata puoi anche usare le frecce.")
                        Text("Frecce: sposta di 10 pt · Maiuscole+frecce: 1 pt").font(.caption).foregroundStyle(.secondary)
                    }
                    HStack {
                        Stepper("Larghezza \(Int(contentSize.width)) pt",value:Binding(get:{contentSize.width},set:{ value in resizeContent(width:value,height:contentSize.height) }),in:80...800,step:5)
                        Stepper("Altezza \(Int(contentSize.height)) pt",value:Binding(get:{contentSize.height},set:{ value in resizeContent(width:contentSize.width,height:value) }),in:40...500,step:5)
                    }.font(.caption)
                }
                if certificateDER == nil {
                    Text("Anteprima senza certificato: il nome sarà aggiornato quando scegli un certificato. La firma richiede un certificato idoneo.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                if rendering { ProgressView("Preparazione appearance…").controlSize(.small) }
                if !issue.isEmpty { Label(issue, systemImage:"exclamationmark.triangle").foregroundStyle(.orange).textSelection(.enabled) }
                else if !rendering, let rendered {
                    Text(rendered.configuration.visible ? (annotationReady ? "Anteprima pronta" : "Preparazione anteprima…") : "Firma invisibile: nessun timbro previsto.")
                        .font(.caption)
                }
                if let pdfDocument {
                    AppearancePDFView(document:pdfDocument, page:configuration.pageIndex, appearance:rendered,
                        stamp:configuration.visible ? configuration.rectangle : nil, quickPosition:quickPosition,
                        choose:{ index,point,resize in choose(index,point,resize) }, interaction: { active in
                            isPlacing = active
                            if active { previewReady(snapshot.identity.id,false) }
                            else if annotationReady, !rendering, issue.isEmpty { previewReady(snapshot.identity.id,true) }
                        }, displayed: { identity, error in
                            guard isActive, !rendering, rendered?.approvalIdentity == identity else { return }
                            annotationReady = error == nil
                            issue = error ?? ""
                            previewReady(snapshot.identity.id, error == nil && !isPlacing)
                        })
                        .frame(minHeight:300,maxHeight:.infinity)
                        .clipShape(RoundedRectangle(cornerRadius:6))
                }
                Text(configuration.visible ? "Clic/trascina per posizionare. Option+trascina per ridimensionare. Da tastiera: “Sposta il timbro” o le frecce sull’anteprima. L'anteprima usa le stesse risorse incorporate nel PDF finale." : "Firma invisibile: nessuna immagine, firma crittografica presente.")
                    .font(.caption).foregroundStyle(.secondary)
                Text("L'aspetto grafico non prova l'integrità. La data locale non è una marca temporale qualificata.").font(.caption).foregroundStyle(.secondary)
            }.padding(5)
        }
        .task(id: snapshot.identity.id) {
            isActive = true
            previewReady(snapshot.identity.id,false)
            do {
                let prepared = try await PDFPreviewPreparation.document(snapshot)
                try Task.checkCancellation()
                // PDFKit object construction and all later viewer access stay MainActor-bound.
                pdfDocument = PDFDocument(data:prepared.bytes)
            } catch {
                if !Task.isCancelled { initializationIssue=error.localizedDescription; render() }
                return
            }
            if let saved = placement?.draft ?? placement?.appearance?.configuration {
                configuration = saved
                configuration.visible = true
                // Migrate only metadata for an existing geometry; never reposition it.
                if configuration.userUnit == nil { configuration.userUnit = try? geometry(for:configuration.pageIndex).userUnit }
            } else {
                do {
                    configuration = try geometry(for:0).defaultAppearance()
                    configuration.showSigner = UserDefaults.standard.object(forKey:"signum.appearance.signer") as? Bool ?? true
                } catch { initializationIssue=error.localizedDescription }
            }
            render()
        }
        .task(id: imageURL) {
            guard let url = imageURL else { return }
            do {
                let image = try await PDFPreviewPreparation.image(url)
                try Task.checkCancellation()
                guard isActive, imageURL == url else { return }
                imageURL = nil
                change { $0.image = image }
            } catch { if !Task.isCancelled, isActive, imageURL == url { imageURL=nil; rendering=false; issue=error.localizedDescription } }
        }
        .onChange(of:configuration) { _ in render() }
        .onChange(of:certificateDER) { _ in render() }
        .onDisappear { isActive = false; renderID = UUID(); renderCoordinator.cancel() }
    }
    private func change(_ mutation:(inout PAdESAppearanceConfiguration)->Void) {
        var next = configuration; mutation(&next)
        guard next != configuration else { return }
        renderCoordinator.cancel(); renderID = UUID(); annotationReady = false
        previewReady(snapshot.identity.id,false)
        if next.pageIndex != configuration.pageIndex || next.orientation != configuration.orientation {
            do {
                let source=configuration
                let target=try geometry(for:next.pageIndex)
                let size=try source.contentSize(pageRotation:rotation(for:source.pageIndex))
                var base=source; base.orientation=next.orientation; base.userUnit=target.userUnit
                var oriented=try base.resized(contentSize:CGSize(width:size.width*source.effectiveUserUnit/target.userUnit,
                    height:size.height*source.effectiveUserUnit/target.userUnit),pageRotation:target.rotation,cropBox:target.cropBox)
                oriented.pageIndex=next.pageIndex
                next=oriented
            } catch { rejectEdit(error); return }
        }
        initializationIssue = nil
        // Persist edits immediately, before asynchronous rendering. A late result
        // cannot restore earlier geometry or mark this new draft ready.
        placement = PAdESPlacement(pageIndex:next.pageIndex,rectangle:next.rectangle,draft:next)
        configuration = next
    }
    private func editing<T>(_ path:WritableKeyPath<PAdESAppearanceConfiguration,T>)->Binding<T> {
        Binding(get:{configuration[keyPath:path]},set:{ value in change { $0[keyPath:path] = value } })
    }
    private func resizeContent(width:CGFloat,height:CGFloat) {
        do {
            let next=try configuration.resized(contentSize:CGSize(width:width/configuration.effectiveUserUnit,height:height/configuration.effectiveUserUnit),
                pageRotation:rotation(for:configuration.pageIndex),cropBox:crop)
            change {$0=next}
        } catch { rejectEdit(error) }
    }
    private func rejectEdit(_ error:Error) {
        renderCoordinator.cancel();renderID=UUID();annotationReady=false;rendering=false
        previewReady(snapshot.identity.id,false);issue=error.localizedDescription
    }
    private func choose(_ index:Int,_ point:CGPoint,_ resize:Bool) {
        var next = configuration
        next.pageIndex = index
        let r = next.rectangle, crop = crop(for:index)
        if resize {
            do { next=try next.resized(toward:point,pageRotation:rotation(for:index),cropBox:crop) }
            catch { rejectEdit(error);return }
        } else {
            next.rectangle.origin = CGPoint(x:min(max(point.x-r.width/2,crop.minX),crop.maxX-r.width),y:min(max(point.y-r.height/2,crop.minY),crop.maxY-r.height))
        }
        change { $0 = next }
    }
    private func render() {
        renderCoordinator.cancel(); renderID = UUID(); annotationReady = false
        guard imageURL == nil else { rendering=true; previewReady(snapshot.identity.id,false); return }
        if let initializationIssue {
            issue=initializationIssue; rendered=nil; rendering=false; previewReady(snapshot.identity.id,false); return
        }
        guard let pdfDocument, !pdfDocument.isEncrypted, pdfDocument.pageCount > configuration.pageIndex, !crop.isEmpty else {
            issue="PDF non disponibile o protetto."; rendered=nil; rendering=false; previewReady(snapshot.identity.id,false); return
        }
        renderCoordinator.cancel()
        let id=UUID(); renderID=id; rendering=true; issue=""; previewReady(snapshot.identity.id,false)
        var config=configuration
        // A certificate-free preview has no invented signer identity. The desired
        // showSigner preference stays in the draft and is reapplied when DER arrives.
        if certificateDER == nil { config.showSigner=false }
        let der=certificateDER ?? Data(), bounds=crop, pageRotation=rotation(for:configuration.pageIndex)
        let draft=configuration
        placement = PAdESPlacement(pageIndex:config.pageIndex,rectangle:config.rectangle,draft:draft)
        do {
            guard try geometry(for:config.pageIndex).userUnit == config.effectiveUserUnit else {
                throw SignumError.module("UserUnit della pagina diverso dalla configurazione del timbro.")
            }
        } catch { issue=error.localizedDescription;rendered=nil;rendering=false;return }
        if let previous = rendered, renderedDER == der, previous.configuration.hasSameArtwork(as: config), (previous.pageRotation ?? 0) == pageRotation {
            do {
                let value = try previous.placed(config,cropBox:bounds)
                rendered = value; rendering = false
                placement = PAdESPlacement(pageIndex:config.pageIndex,rectangle:config.rectangle,appearance:value,draft:draft)
            } catch { issue=error.localizedDescription; rendered=nil; rendering=false }
            return
        }
        do { try config.validate(cropBox:bounds,pageRotation:pageRotation) }
        catch { issue="Posizionamento non valido: " + error.localizedDescription; rendered=nil; rendering=false; return }
        renderCoordinator.submit(config,der:der,crop:bounds,pageRotation:pageRotation,previous:rendered) { result in
            guard isActive, renderID == id else { return }; rendering=false
            switch result {
            case .success(let value): rendered=value; renderedDER=der; issue=""; placement = PAdESPlacement(pageIndex:config.pageIndex,rectangle:config.rectangle,appearance:value,draft:draft)
            case .failure(let error): issue=error.localizedDescription; rendered=nil; previewReady(snapshot.identity.id,false)
            }
        }
    }
    private func chooseImage() {
        let chooser=NSOpenPanel(); chooser.allowedContentTypes=[.png,.jpeg]; chooser.allowsMultipleSelection=false
        guard chooser.runModal() == .OK, let url=chooser.url else { return }
        renderCoordinator.cancel(); renderID=UUID(); annotationReady=false; rendering=true
        previewReady(snapshot.identity.id,false)
        imageURL = url
    }
}

enum StampQuickPosition: CaseIterable {
    case bottomRight, bottomLeft, bottomCentre, topRight, topLeft, centre
    var title: String {
        switch self {
        case .bottomRight: return "In basso a destra"
        case .bottomLeft: return "In basso a sinistra"
        case .bottomCentre: return "In basso al centro"
        case .topRight: return "In alto a destra"
        case .topLeft: return "In alto a sinistra"
        case .centre: return "Al centro della pagina"
        }
    }
}

private struct AppearancePDFView:NSViewRepresentable {
    let document:PDFDocument, page:Int, appearance:RenderedPAdESAppearance?
    let stamp:CGRect?
    let quickPosition:(id: UUID, position: StampQuickPosition)?
    let choose:(Int,CGPoint,Bool)->Void
    let interaction:(Bool)->Void
    let displayed:(String,String?)->Void
    final class Coordinator { var reported: String?; var appliedQuickPosition: UUID? }
    func makeCoordinator()->Coordinator { Coordinator() }
    func makeNSView(context:Context)->PlacementPDFView {
        PlacementPDFView()
    }
    func updateNSView(_ v:PlacementPDFView,context:Context) {
        v.install(document:document,pageIndex:page)
        v.onInteraction = interaction
        v.onChoose = { p,point in choose(document.index(for:p),point,false) }
        v.onResize = { p,point in choose(document.index(for:p),point,true) }
        v.stamp = stamp
        if let quickPosition, context.coordinator.appliedQuickPosition != quickPosition.id {
            context.coordinator.appliedQuickPosition = quickPosition.id
            DispatchQueue.main.async { v.place(at: quickPosition.position) }
        }
        v.signatureOverlay.displayed = { identity, error in
            let result = identity + "|" + (error ?? "ready")
            if context.coordinator.reported != result {
                context.coordinator.reported = result
                DispatchQueue.main.async { displayed(identity,error) }
            }
        }
        v.updatePlacementOverlay(appearance)
    }
}
final class PlacementPDFView: KeyLoopPDFView {
    let signatureOverlay = SignaturePlacementOverlay()
    @discardableResult func updatePlacementOverlay(_ value: RenderedPAdESAppearance?) -> String? {
        if signatureOverlay.superview == nil {
            signatureOverlay.viewer = self
            addSubview(signatureOverlay, positioned:.above, relativeTo:nil)
        }
        return signatureOverlay.update(value)
    }
    private var needsPageFit = false
    func install(document:PDFDocument,pageIndex:Int) {
        let changed = self.document !== document
        if changed {
            signatureOverlay.clear()
            displayMode = .singlePage; displayBox = .cropBox
            self.document = document
            needsPageFit = true
        }
        if let selected = document.page(at:pageIndex), currentPage !== selected {
            go(to:selected); needsPageFit = true
        }
        if needsPageFit { needsLayout = true }
    }
    override func layout() {
        super.layout()
        defer { signatureOverlay.updateGeometry() }
        guard needsPageFit, document != nil, bounds.width > 0, bounds.height > 0 else { return }
        let fit = scaleFactorForSizeToFit
        guard fit.isFinite, fit > 0 else { return }
        needsPageFit = false
        // Set limits after document/layout. PDFKit setters can disable autoScales;
        // apply the measured fit explicitly, then preserve subsequent user zoom.
        autoScales = false; minScaleFactor = min(0.25,fit/4); maxScaleFactor = max(5,fit*2)
        scaleFactor = fit
    }
    var onInteraction: ((Bool) -> Void)?
    var onResize: ((PDFPage, CGPoint) -> Void)?
    var onChoose: ((PDFPage, CGPoint) -> Void)?
    /// The stamp rectangle in page space; nil when the signature is invisible.
    var stamp: CGRect? { didSet { updateAccessibility() } }

    override var acceptsFirstResponder: Bool { stamp != nil }
    override func becomeFirstResponder() -> Bool { needsDisplay = true; return super.becomeFirstResponder() }
    override func resignFirstResponder() -> Bool { needsDisplay = true; return super.resignFirstResponder() }

    /// Arrow keys move the stamp as seen on screen (10 pt, or 1 pt with Shift),
    /// whatever the page rotation; other keys keep PDFView behaviour.
    override func keyDown(with event: NSEvent) {
        let step: CGFloat = event.modifierFlags.contains(.shift) ? 1 : 10
        let delta: CGVector
        switch event.specialKey {
        case .leftArrow?: delta = .init(dx: -step, dy: 0)
        case .rightArrow?: delta = .init(dx: step, dy: 0)
        case .upArrow?: delta = .init(dx: 0, dy: step)
        case .downArrow?: delta = .init(dx: 0, dy: -step)
        default: super.keyDown(with: event); return
        }
        guard !nudge(by: delta) else { return }
        super.keyDown(with: event)
    }

    /// Moves the stamp centre by `delta` points on screen; false when there is nothing to move.
    @discardableResult func nudge(by delta: CGVector) -> Bool {
        guard let stamp, let page = currentPage else { return false }
        let centre = convert(CGPoint(x: stamp.midX, y: stamp.midY), from: page)
        let scale = max(scaleFactor, 0.01)
        let target = convert(CGPoint(x: centre.x + delta.dx * scale, y: centre.y + delta.dy * scale), to: page)
        onInteraction?(true); onChoose?(page, target); onInteraction?(false)
        return true
    }

    /// Places the stamp in a corner or the centre of the page as seen on screen.
    func place(at position: StampQuickPosition) {
        guard let stamp, let page = currentPage else { return }
        let pageRect = convert(page.bounds(for: displayBox), from: page)
        let stampRect = convert(stamp, from: page)
        let margin = 24 * max(scaleFactor, 0.01)
        let halfW = stampRect.width / 2 + margin, halfH = stampRect.height / 2 + margin
        let x: CGFloat, y: CGFloat
        switch position {
        case .bottomRight: x = pageRect.maxX - halfW; y = pageRect.minY + halfH
        case .bottomLeft: x = pageRect.minX + halfW; y = pageRect.minY + halfH
        case .topRight: x = pageRect.maxX - halfW; y = pageRect.maxY - halfH
        case .topLeft: x = pageRect.minX + halfW; y = pageRect.maxY - halfH
        case .bottomCentre: x = pageRect.midX; y = pageRect.minY + halfH
        case .centre: x = pageRect.midX; y = pageRect.midY
        }
        onInteraction?(true); onChoose?(page, convert(CGPoint(x: x, y: y), to: page)); onInteraction?(false)
    }

    private func updateAccessibility() {
        let pageNumber = currentPage.flatMap { document?.index(for: $0) }.map { $0 + 1 }
        setAccessibilityLabel(stamp == nil ? "Anteprima del documento" :
            "Anteprima del documento con il timbro di firma" + (pageNumber.map { ", pagina \($0)" } ?? ""))
        setAccessibilityHelp(stamp == nil ? nil :
            "Usa le frecce per spostare il timbro di 10 punti, con Maiuscole di 1 punto, oppure il menu Sposta il timbro.")
    }

    override func mouseDown(with event: NSEvent) {
        onInteraction?(true)
        choose(event)
    }

    override func mouseDragged(with event: NSEvent) {
        choose(event)
    }

    override func mouseUp(with event: NSEvent) {
        choose(event)
        onInteraction?(false)
    }

    private func choose(_ event: NSEvent) {
        let point = convert(event.locationInWindow, from: nil)
        guard let page = page(for: point, nearest: true) else { return }
        if event.modifierFlags.contains(.option) { onResize?(page,convert(point,to:page)) }
        else { onChoose?(page, convert(point, to: page)) }
    }

}

#endif

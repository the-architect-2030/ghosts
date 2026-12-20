fn main() {
    // Compile the root dashboard; it imports theme.slint, components/*,
    // pages/* and tray.slint so each UI area stays small and editable.
    slint_build::compile("../../ui/dashboard.slint").expect("compile Slint dashboard");
}

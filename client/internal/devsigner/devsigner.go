//go:build devsigner

package devsigner

// Enabled reports whether this binary was built with the devsigner tag.
// Release builds must report false; `make dist` checks this.
const Enabled = true

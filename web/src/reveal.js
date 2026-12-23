// Action for a message at the top of a long dialog: scroll to it when it
// appears, as the button that caused it is at the bottom.
export const reveal = (node) => node.scrollIntoView({ block: 'nearest' });

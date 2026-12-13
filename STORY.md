# Case File 5: Directory

If Case File 4 was a second site, Case File 5 is what looks like
headquarters: "Directory," a Domain Controller with its own
supporting app, "search-intranet," relayed onto one of Directory's own
published ports so the two are reachable together.

search-intranet's login doesn't trust its own query language properly
— a NoSQL operator-injection bypass hands over a working
low-privilege account without a password at all. That account doesn't
look like much until an authenticated LDAP read turns up something
Meridian's own security team should have flagged years ago: a
leftover ACE granting this low-privilege user the right to reset a
higher-privileged service account's password. One `ldapmodify`, and
Odalys is that service account.

The finale reads a gated attribute on the Domain Admins group itself —
readable now, with the privilege chain above, and not before. It
isn't domain admin yet. But it's the first time anything in this
engagement has looked at Domain Admins head-on, and it won't be the
last.

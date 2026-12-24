# stowaway: the answer

This page gives away lab 3.2.

The function is `gethostname`. The program stores the name with each byte
changed by an exclusive or with `0x21`, decodes it on the stack, and passes it
to `dlsym`. So `dlsym` is in the list of imports and `gethostname` is not.

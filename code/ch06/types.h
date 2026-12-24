struct reading {
    char name[12];
    unsigned int start;
    unsigned int end;
    unsigned short kind;
    unsigned short day;
    unsigned int cents;
    struct reading *next;
};

// orchard, the target of lab 7.2: four classes, compiled without type_info.
#include <cstdio>
#include <cstdlib>

class Tree {
public:
    explicit Tree(int age) : age_(age) {}
    virtual void grow() { age_++; }
    virtual int fruit() const { return 0; }
    virtual void print() const { std::printf("tree of %d years, %d fruit\n", age_, fruit()); }

protected:
    int age_;
};

class Apple : public Tree {
public:
    explicit Apple(int age) : Tree(age) {}
    int fruit() const override { return age_ * 40; }
};

class Cherry : public Tree {
public:
    explicit Cherry(int age) : Tree(age) {}
    void grow() override { age_ += 2; }
    int fruit() const override { return age_ > 3 ? 900 : 0; }
};

class Pear : public Apple {
public:
    explicit Pear(int age) : Apple(age) {}
    int fruit() const override { return Apple::fruit() / 2 + 7; }
};

__attribute__((noipa)) static Tree *plant(int kind, int age)
{
    switch (kind) {
    case 0: return new Tree(age);
    case 1: return new Apple(age);
    case 2: return new Cherry(age);
    default: return new Pear(age);
    }
}

int main()
{
    for (int kind = 0; kind < 4; kind++) {
        Tree *t = plant(kind, 3);

        t->grow();
        t->print();
        ::operator delete(t);
    }
}

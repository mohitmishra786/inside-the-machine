// aviary, the C++ program of chapter 7: a base class, two derived classes and
// strings.
#include <cstdio>
#include <memory>
#include <string>
#include <vector>

// ANCHOR: classes
class Bird {
public:
    Bird(std::string name, int grams)
        : name_(std::move(name)), grams_(grams) {}
    virtual ~Bird() = default;
    virtual const char *sound() const = 0;
    virtual int feed(int days) const { return grams_ * days / 10; }
    const std::string &name() const { return name_; }

protected:
    std::string name_;
    int grams_;
};

class Owl : public Bird {
public:
    using Bird::Bird;
    const char *sound() const override { return "hoot"; }
};

class Parrot : public Bird {
public:
    Parrot(std::string name, int grams, std::string word)
        : Bird(std::move(name), grams), word_(std::move(word)) {}
    const char *sound() const override { return word_.c_str(); }
    int feed(int days) const override { return grams_ * days / 5; }

private:
    std::string word_;
};
// ANCHOR_END: classes

// ANCHOR: report
__attribute__((noipa)) static void report(const Bird &b)
{
    std::printf("%s says %s and eats %d g\n", b.name().c_str(), b.sound(), b.feed(7));
}
// ANCHOR_END: report

int main(int argc, char **)
{
    std::vector<std::unique_ptr<Bird>> birds;

    birds.push_back(std::make_unique<Owl>("Minerva", 600));
    birds.push_back(std::make_unique<Parrot>("Captain Flint", argc * 400, "pieces of eight"));
    for (const auto &b : birds)
        report(*b);
}
